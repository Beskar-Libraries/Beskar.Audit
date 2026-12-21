extern alias Generator;

using System.Globalization;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using AuditSourceGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorAuditRegressionTests
{
   [Test]
   public async Task GeneratedCatalogExtensionsAndScopeFacadesAreInternalAndDoNotCollideAcrossProjects()
   {
      const string libSource =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace DomainLib;

         [AuditEvent("tenant.lib.created", Template = "Lib created {ItemId}")]
         public readonly partial record struct TenantLibCreatedEvent(
            [AuditScope("tenant")] string TenantId,
            string ItemId);
         """;

      var libResult = GeneratorTestHarness.RunGenerator(libSource);
      var libCatalog = libResult.GeneratedSources["Beskar.Audit.EventCatalog.g.cs"];
      var libExt = libResult.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];

      await Assert.That(libResult.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(libCatalog).Contains("internal static class AuditEventCatalog");
      await Assert.That(libCatalog).DoesNotContain("public static class AuditEventCatalog");
      await Assert.That(libExt).Contains("internal static class AuditRecorderExtensions");
      await Assert.That(libExt).Contains("internal readonly struct TenantAuditScope");
      await Assert.That(libExt).DoesNotContain("public static class AuditRecorderExtensions");
      await Assert.That(libExt).DoesNotContain("public readonly struct TenantAuditScope");

      var libBaseCompilation = GeneratorTestHarness.CreateContractsOnlyCompilation(libSource);
      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var libDriver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview));

      libDriver.RunGeneratorsAndUpdateCompilation(libBaseCompilation, out var libOutput, out _);

      using var libStream = new MemoryStream();
      var libEmit = libOutput.Emit(libStream);
      await Assert.That(libEmit.Success).IsTrue();

      var libRef = MetadataReference.CreateFromImage(libStream.ToArray());

      const string appSource =
         """
         using System.Threading.Tasks;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Interfaces;
         using Beskar.Audit.Generated;
         using DomainLib;

         namespace AppHost;

         [AuditEvent("tenant.app.updated", Template = "App updated {Name}")]
         public readonly partial record struct TenantAppUpdatedEvent(
            [AuditScope("tenant")] string TenantId,
            string Name);

         public static class AppConsumer
         {
            public static async ValueTask RunAsync(IAuditRecorder recorder)
            {
               var scope = recorder.ForTenant("t-1");
               await scope.AppUpdatedAsync("alpha");
               var libEvent = new TenantLibCreatedEvent("t-1", "i-1");
               await recorder.RecordAsync(in libEvent);
               _ = AuditEventCatalog.Instance;
            }
         }
         """;

      var appBaseCompilation = GeneratorTestHarness
         .CreateContractsOnlyCompilation(appSource)
         .AddReferences(libRef);

      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview));

      driver.RunGeneratorsAndUpdateCompilation(appBaseCompilation, out var appOutput, out var genDiags);

      var appErrorsAndWarnings = appOutput
         .GetDiagnostics()
         .Where(static d => d.Severity is DiagnosticSeverity.Error or DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(genDiags.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(appErrorsAndWarnings.Length).IsEqualTo(0);
   }

   [Test]
   public async Task OverriddenAndDerivedPositionalRecordProtectionAttributesDoNotLeakPlaintext()
   {
      const string source =
         """
         using System.IO;
         using System.Text;
         using System.Text.Json;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace InheritedProtection;

         public abstract record BaseSecretEvent
         {
            [AuditRedact]
            public virtual string SecretValue { get; init; } = string.Empty;

            [AuditPersonalData]
            public virtual string OwnerEmail { get; init; } = string.Empty;

            [AuditIgnore]
            public virtual string InternalScratch { get; init; } = string.Empty;

            [AuditActor]
            public virtual string ActorId { get; init; } = string.Empty;
         }

         [AuditEvent("sec.override.leak")]
         public sealed partial record DerivedOverrideEvent : BaseSecretEvent
         {
            public override string SecretValue { get; init; } = string.Empty;
            public override string OwnerEmail { get; init; } = string.Empty;
            public override string InternalScratch { get; init; } = string.Empty;
            public override string ActorId { get; init; } = string.Empty;
         }

         public abstract record PositionalBaseEvent(string ApiSecret);

         [AuditEvent("sec.derived.positional")]
         public sealed partial record DerivedPositionalEvent([AuditRedact] string ApiSecret) : PositionalBaseEvent(ApiSecret);

         public static class Driver
         {
            public static (string OverrideJson, string? OverrideActor, string PositionalJson) Run()
            {
               using var keyStore = new InMemoryAuditSubjectKeyStore();
               var protector = new AesGcmAuditPersonalDataProtector(keyStore);

               var ev1 = new DerivedOverrideEvent
               {
                  SecretValue = "TOP_SECRET_123",
                  OwnerEmail = "alice@example.com",
                  InternalScratch = "DO_NOT_SERIALIZE",
                  ActorId = "actor-99"
               };

               var meta1 = ev1.ExtractMetadata(DefaultAuditRedactor.Instance);

               using var ms1 = new MemoryStream();
               using (var w1 = new Utf8JsonWriter(ms1))
               {
                  w1.WriteStartObject();
                  ev1.WritePayloadJson(w1, DefaultAuditRedactor.Instance, protector);
                  w1.WriteEndObject();
               }

               var ev2 = new DerivedPositionalEvent("SUPER_SECRET_KEY");

               using var ms2 = new MemoryStream();
               using (var w2 = new Utf8JsonWriter(ms2))
               {
                  w2.WriteStartObject();
                  ev2.WritePayloadJson(w2, DefaultAuditRedactor.Instance, protector);
                  w2.WriteEndObject();
               }

               return (Encoding.UTF8.GetString(ms1.ToArray()), meta1.ActorId, Encoding.UTF8.GetString(ms2.ToArray()));
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("InheritedProtection.Driver");
      var (overrideJson, overrideActor, positionalJson) =
         ((string, string?, string))driverType.GetMethod("Run")!.Invoke(null, null)!;

      await Assert.That(overrideActor).IsEqualTo("actor-99");
      await Assert.That(overrideJson).DoesNotContain("TOP_SECRET_123");
      await Assert.That(overrideJson).Contains("\"secretValue\":\"***\"");
      await Assert.That(overrideJson).DoesNotContain("alice@example.com");
      await Assert.That(overrideJson).Contains("enc:v1:");
      await Assert.That(overrideJson).DoesNotContain("DO_NOT_SERIALIZE");
      await Assert.That(positionalJson).DoesNotContain("SUPER_SECRET_KEY");
      await Assert.That(positionalJson).Contains("\"apiSecret\":\"***\"");
   }

   [Test]
   public async Task NonStringRedactedHashedAndShreddedPersonalDataFormatAccuratelyInCatalog()
   {
      const string source =
         """
         using System;
         using System.Threading.Tasks;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;
         using Beskar.Audit.Generated;
         using Beskar.Audit.Recording;
         using Beskar.Audit.Security;
         using Beskar.Audit.Sinks.Memory;

         namespace NonStringFormatting;

         [AuditEvent("sec.pin.checked", Template = "PIN={PinCode} Token={TokenId} DOB={BirthDate} Rem={RemovedPin}")]
         public readonly partial record struct PinPiiEvent(
            [AuditSubject] string SubjectId,
            [AuditRedact] int PinCode,
            [AuditHash] Guid TokenId,
            [AuditPersonalData] DateOnly BirthDate,
            [AuditRedact(AuditRedactionMode.Remove)] int RemovedPin);

         public static class Driver
         {
            public static async Task<(string NoProtector, string Decrypted, string Shredded, string DirectPersisted)> RunAsync()
            {
               using var keyStore = new InMemoryAuditSubjectKeyStore();
               var protector = new AesGcmAuditPersonalDataProtector(keyStore);
               var sink = new InMemoryAuditSink();
               var recorder = new AuditRecorder(
                  sink,
                  new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
                  personalDataProtector: protector);

               var ev = new PinPiiEvent("sub-1", 4321, Guid.Parse("11111111-2222-3333-4444-555555555555"), new DateOnly(1990, 5, 1), 9999);
               var record = await recorder.RecordAsync(in ev);

               var noProtector = AuditEventCatalog.FormatRecord(record, language: "en", protector: null)!;
               var decrypted = AuditEventCatalog.FormatRecord(record, language: "en", protector: protector)!;

               keyStore.ShredSubject("sub-1");

               var shredded = AuditEventCatalog.FormatRecord(record, language: "en", protector: protector)!;

               record.TryReadPayload<PinPiiEvent>(out var parsed, protector: null);
               var directPersisted = parsed.FormatMessage("en", DefaultAuditRedactor.Instance, isPersistedRead: true, revealPersonalData: false)!;

               return (noProtector, decrypted, shredded, directPersisted);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("NonStringFormatting.Driver");
      var task = (Task<(string, string, string, string)>)driverType.GetMethod("RunAsync")!.Invoke(null, null)!;
      var (noProtector, decrypted, shredded, directPersisted) = await task;

      await Assert.That(noProtector).Contains("PIN=***");
      await Assert.That(noProtector).Contains("Token=sha256:");
      await Assert.That(noProtector).Contains("DOB=[PERSONAL_DATA]");
      await Assert.That(noProtector).EndsWith("Rem=");
      await Assert.That(noProtector).DoesNotContain("PIN=0");
      await Assert.That(noProtector).DoesNotContain("00000000-0000-0000-0000-000000000000");

      await Assert.That(decrypted).Contains("PIN=***");
      await Assert.That(decrypted).Contains("Token=sha256:");
      await Assert.That(decrypted).Contains("DOB=05/01/1990");

      await Assert.That(shredded).Contains("PIN=***");
      await Assert.That(shredded).Contains("DOB=[ERASED]");
      await Assert.That(shredded).DoesNotContain("01/01/0001");

      await Assert.That(directPersisted).Contains("PIN=***");
      await Assert.That(directPersisted).Contains("Token=[HASHED]");
      await Assert.That(directPersisted).Contains("DOB=[PERSONAL_DATA]");
      await Assert.That(directPersisted).EndsWith("Rem=");
   }

   [Test]
   public async Task KeywordNamespacesAndCaseInsensitiveCollisionsDoNotCrashGenerator()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace @event.@class
         {
            [AuditEvent("kw.ns.one", Template = "One {Id}")]
            public readonly partial record struct OrderCreated(string Id);

            [AuditEvent("kw.ns.two", Template = "Two {Id}")]
            public readonly partial record struct ordercreated(string Id);
         }

         namespace Demo
         {
            [AuditEvent("case.ns.upper", Template = "Upper {Id}")]
            public readonly partial record struct PingEvent(string Id);
         }

         namespace demo
         {
            [AuditEvent("case.ns.lower", Template = "Lower {Id}")]
            public readonly partial record struct PingEvent(string Id);
         }
         """);

      await Assert.That(result.DriverRunResult.Results[0].Exception).IsNull();
      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.Keys.Count(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsEqualTo(4);
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.Contains('@'))).IsFalse();
   }

   [Test]
   public async Task EdgeCaseDeclarationsCompileCleanlyWithoutInvalidCSharp()
   {
      const string externalLibSource =
         """
         namespace ExternalBase
         {
            public class ExternalBaseEvent
            {
               internal string HiddenInternal { get; set; } = "secret";
               public string SharedProp { get; internal set; } = "shared";
            }
         }
         """;

      var extCompilation = GeneratorTestHarness.CreateContractsOnlyCompilation(externalLibSource);
      using var extStream = new MemoryStream();
      var extEmit = extCompilation.Emit(extStream);
      await Assert.That(extEmit.Success).IsTrue();
      var extRef = MetadataReference.CreateFromImage(extStream.ToArray());

      const string source =
         """
         using System;
         using Beskar.Audit.Contracts.Attributes;

         namespace EdgeDeclarations;

         public enum SignedLevel : sbyte
         {
            MinusOne = -1,
            Zero = 0
         }

         public abstract class AbstractMeta
         {
            public string Label { get; init; } = string.Empty;
         }

         public sealed class PrivateCtorMeta
         {
            private PrivateCtorMeta() { }
            public string Tag { get; init; } = string.Empty;
         }

         public class BaseWithPrivateProp
         {
            private string PrivateOnly { get; set; } = "private";
            public string Visible { get; set; } = string.Empty;
         }

         internal sealed class InternalTypeArg { }

         public static class OuterGeneric<T>
         {
            public sealed class NestedPublic { }
         }

         [AuditEvent("edge.external.base")]
         public sealed partial class DerivedExternalEvent : ExternalBase.ExternalBaseEvent
         {
            public string Code { get; set; } = string.Empty;
         }

         [AuditEvent("edge.private.base")]
         public sealed partial class DerivedPrivateBaseEvent : BaseWithPrivateProp
         {
            public string Action { get; set; } = string.Empty;
         }

         [AuditEvent("edge.abstract.nested")]
         public sealed partial class NestedAbstractHolderEvent
         {
            public AbstractMeta? Meta { get; set; }
            public PrivateCtorMeta? PrivateMeta { get; set; }
         }

         [AuditEvent("edge.private.ctor")]
         public sealed partial class PrivateCtorEvent
         {
            public string Id { get; }
            private PrivateCtorEvent(string id) => Id = id;
         }

         [AuditEvent("edge.neg.enum")]
         public readonly partial record struct NegativeEnumEvent(
            [AuditScope("user")] string UserId,
            SignedLevel Level = SignedLevel.MinusOne);

         [AuditEvent("edge.digit.facade")]
         public readonly partial record struct User2FaEnabledEvent(
            [AuditScope("user")] string UserId,
            string Method);

         [AuditEvent("edge.builtin.collide")]
         public readonly partial record struct UserRecordRawEvent(
            [AuditScope("user")] string UserId,
            string __ev,
            string _recorder);

         [AuditEvent("edge.params.optional")]
         public sealed partial class ParamsAfterOptionalEvent
         {
            public string Name { get; }
            public string[] Tags { get; }
            public ParamsAfterOptionalEvent(string name = "default", params string[] tags)
            {
               Name = name;
               Tags = tags;
            }
         }

         [AuditEvent("edge.mismatched.ctor")]
         public sealed partial class MismatchedCtorEvent
         {
            public string Value { get; }
            public MismatchedCtorEvent(int value) => Value = value.ToString();
         }

         [AuditEvent("edge.outer.generic.internal")]
         public sealed partial class OuterGenericInternalArgEvent
         {
            internal OuterGeneric<InternalTypeArg>.NestedPublic Value { get; }
            internal OuterGenericInternalArgEvent(OuterGeneric<InternalTypeArg>.NestedPublic value) => Value = value;
         }

         [AuditEvent("edge.tuple.one")]
         public readonly partial record struct TupleScopeOneEvent([AuditScope("pair")] (string A, int B) Key);

         [AuditEvent("edge.tuple.two")]
         public readonly partial record struct TupleScopeTwoEvent([AuditScope("pair")] (string X, int Y) Key);

         [AuditEvent("edge.dynamic.one")]
         public readonly partial record struct DynamicScopeEvent([AuditScope("dyn")] dynamic Key);

         [AuditEvent("edge.dynamic.two")]
         public readonly partial record struct ObjectScopeEvent([AuditScope("dyn")] object Key);
         """;

      var baseCompilation = GeneratorTestHarness
         .CreateContractsOnlyCompilation(source)
         .AddReferences(extRef);

      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview));

      driver.RunGeneratorsAndUpdateCompilation(baseCompilation, out var outputCompilation, out var genDiags);
      var compErrors = outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray();

      await Assert.That(genDiags.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(string.Join(" | ", compErrors.Select(static d => $"{d.Id}: {d.GetMessage(CultureInfo.InvariantCulture)}"))).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task SensitiveCollectionsReportBA0007AndPersonalDataCollectionsRoundTrip()
   {
      var diagResult = GeneratorTestHarness.RunGenerator(
         """
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;

         namespace CollectionDiagnostics;

         public sealed record ContactItem(string Email);

         [AuditEvent("col.sensitive")]
         public sealed partial record CollectionSensitiveEvent(List<ContactItem> Contacts);
         """);

      var warnings = diagResult.GeneratorDiagnostics
         .Where(static d => d.Id == AuditSourceGenerator.UnprotectedSensitivePropertyId)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Email");

      const string runtimeSource =
         """
         using System.Collections.Generic;
         using System.IO;
         using System.Text;
         using System.Text.Json;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Security;

         namespace CollectionProtection;

         public sealed record AddressCard(string Street, string City);

         [AuditEvent("col.protected")]
         public sealed partial record ProtectedCollectionEvent(
            [AuditSubject] string SubjectId,
            [AuditPersonalData] List<string> Emails,
            [AuditPersonalData] AddressCard HomeAddress,
            [AuditRedact] string[] RecoveryCodes);

         public static class Driver
         {
            public static (string Json, bool ReadOk, string FirstEmail, string Street, string FirstCode) Run()
            {
               using var keyStore = new InMemoryAuditSubjectKeyStore();
               var protector = new AesGcmAuditPersonalDataProtector(keyStore);
               var ev = new ProtectedCollectionEvent(
                  "sub-col",
                  ["a@example.com", "b@example.com"],
                  new AddressCard("123 Main St", "Berlin"),
                  ["CODE-1", "CODE-2"]);

               using var ms = new MemoryStream();
               using (var w = new Utf8JsonWriter(ms))
               {
                  w.WriteStartObject();
                  ev.WritePayloadJson(w, DefaultAuditRedactor.Instance, protector);
                  w.WriteEndObject();
               }

               var bytes = ms.ToArray();
               var json = Encoding.UTF8.GetString(bytes);
               var ok = ProtectedCollectionEvent.TryReadPayloadJson(bytes, out var restored, protector);

               return (json, ok, restored.Emails[0], restored.HomeAddress.Street, restored.RecoveryCodes[0]);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(runtimeSource);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("CollectionProtection.Driver");
      var (json, readOk, firstEmail, street, firstCode) =
         ((string, bool, string, string, string))driverType.GetMethod("Run")!.Invoke(null, null)!;

      await Assert.That(json).DoesNotContain("a@example.com");
      await Assert.That(json).DoesNotContain("123 Main St");
      await Assert.That(json).DoesNotContain("CODE-1");
      await Assert.That(json).DoesNotContain("System.Collections");
      await Assert.That(json).DoesNotContain("System.String[]");
      await Assert.That(readOk).IsTrue();
      await Assert.That(firstEmail).IsEqualTo("a@example.com");
      await Assert.That(street).IsEqualTo("123 Main St");
      await Assert.That(firstCode).IsEqualTo("***");
   }

   [Test]
   public async Task ProtectedScopeSkipsPlaintextFacadeAndProtectedEntitySkipsEntityExtractor()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace ProtectedRoles;

         [AuditEvent("roles.protected")]
         public readonly partial record struct ProtectedRolesEvent(
            [AuditScope("secret_tenant"), AuditHash] string TenantSecret,
            [AuditEntity("user"), AuditPersonalData] string UserEmail,
            [AuditEntity("order")] string OrderId);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var ext = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];
      var catalog = result.GeneratedSources["Beskar.Audit.EventCatalog.g.cs"];

      await Assert.That(ext).DoesNotContain("ForSecretTenant");
      await Assert.That(ext).DoesNotContain("SecretTenantAuditScope");
      await Assert.That(catalog).DoesNotContain("EntityType => \"user\"");
      await Assert.That(catalog).Contains("EntityType => \"order\"");
   }

   [Test]
   public async Task FormatRecordLocalizedHandlesUnclosedBraceAndCustomPersonalDataEnvelope()
   {
      const string source =
         """
         using System;
         using System.Threading.Tasks;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;
         using Beskar.Audit.Contracts.Interfaces;
         using Beskar.Audit.Generated;
         using Beskar.Audit.Recording;
         using Beskar.Audit.Sinks.Memory;

         namespace CustomLocalized;

         public sealed class CustomPrefixProtector : IAuditPersonalDataProtector
         {
            public string? Protect(string? subjectId, string propertyName, string? plaintext)
               => plaintext is null ? null : "vault:" + plaintext;

            public string? Unprotect(string propertyName, string? protectedValue)
               => protectedValue is not null && protectedValue.StartsWith("vault:", StringComparison.Ordinal)
                  ? protectedValue.Substring("vault:".Length)
                  : protectedValue;
         }

         [AuditEvent("loc.custom.envelope", Template = "{Actor} -> {SecretEmail}")]
         public readonly partial record struct CustomEnvelopeEvent(
            string Actor,
            [AuditPersonalData] string SecretEmail);

         public static class Driver
         {
            public static async Task<(string WithBrace, string Decrypted, string Masked)> RunAsync()
            {
               var protector = new CustomPrefixProtector();
               var sink = new InMemoryAuditSink();
               var recorder = new AuditRecorder(
                  sink,
                  new AuditRecorderOptions { HashChainMode = AuditHashChainMode.Disabled },
                  personalDataProtector: protector);

               var ev = new CustomEnvelopeEvent("alice", "alice@secret.test");
               var record = await recorder.RecordAsync(in ev);

               var withBrace = AuditEventCatalog.FormatRecordLocalized(record, static _ => "{not a token {Actor}", protector);
               var decrypted = AuditEventCatalog.FormatRecordLocalized(record, static _ => "Mail={secretEmail}", protector);
               var masked = AuditEventCatalog.FormatRecordLocalized(record, static _ => "Mail={secretEmail}", protector: null);

               return (withBrace, decrypted, masked);
            }
         }
         """;

      using var compiled = CompiledGeneratedAssembly.Compile(source);

      await Assert.That(compiled.RunResult.CompilationDiagnostics.Length).IsEqualTo(0);

      var driverType = compiled.GetRequiredType("CustomLocalized.Driver");
      var task = (Task<(string, string, string)>)driverType.GetMethod("RunAsync")!.Invoke(null, null)!;
      var (withBrace, decrypted, masked) = await task;

      await Assert.That(withBrace).IsEqualTo("{not a token alice");
      await Assert.That(decrypted).IsEqualTo("Mail=alice@secret.test");
      await Assert.That(masked).IsEqualTo("Mail=[PERSONAL_DATA]");
   }
}
