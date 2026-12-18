extern alias Generator;

using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using AuditGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Diagnostics;

public sealed class GeneratorDiagnosticsTests
{
   [Test]
   public async Task DuplicateEventCodeReportsBA0001()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("guild.dup")]
         public readonly partial record struct FirstEvent(string Value);

         [AuditEvent("guild.dup")]
         public readonly partial record struct SecondEvent(string Value);
         """);

      await Assert.That(result.GeneratorDiagnostics.Any(static d => d.Id == AuditGenerator.DuplicateEventCodeId && d.Severity == DiagnosticSeverity.Error)).IsTrue();
   }

   [Test]
   public async Task NonPartialAuditEventReportsBA0002()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("guild.nonpartial")]
         public readonly record struct NonPartialEvent(string Value);
         """);

      await Assert.That(result.GeneratorDiagnostics.Any(static d => d.Id == AuditGenerator.AuditEventMustBePartialId && d.Severity == DiagnosticSeverity.Error)).IsTrue();
   }

   [Test]
   public async Task NonPartialAuditDiffReportsBA0003()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("guild.diff.nonpartial")]
         public sealed record NonPartialDiff(string Value);
         """);

      await Assert.That(result.GeneratorDiagnostics.Any(static d => d.Id == AuditGenerator.AuditDiffMustBePartialId && d.Severity == DiagnosticSeverity.Error)).IsTrue();
   }

   [Test]
   public async Task MultipleRoleMarkersReportBA0004ForAllRoles()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("guild.multi.roles")]
         public readonly partial record struct MultiRoleEvent(
            [AuditScope("guild")] string ScopeA,
            [AuditScope("guild")] string ScopeB,
            [AuditActor] string ActorA,
            [AuditActor] string ActorB,
            [AuditTarget] string TargetA,
            [AuditTarget] string TargetB,
            [AuditSubject] string SubjectA,
            [AuditSubject] string SubjectB);
         """);

      var roleErrors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId).ToArray();

      await Assert.That(roleErrors.Length).IsEqualTo(4);
   }

   [Test]
   public async Task ConflictingProtectionAttributesReportBA0005OnEventAndDiff()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("guild.conflict.event")]
         public readonly partial record struct ConflictEvent([AuditRedact, AuditHash] string Token);

         [AuditDiff("guild.conflict.diff")]
         public sealed partial record ConflictDiff([AuditHash, AuditPersonalData] string Email);
         """);

      var conflictErrors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId).ToArray();

      await Assert.That(conflictErrors.Length).IsEqualTo(2);
   }

   [Test]
   public async Task EmptyEventCodeReportsBA0006OnEventAndDiff()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("   ")]
         public readonly partial record struct EmptyEvent(string Value);

         [AuditDiff("")]
         public sealed partial record EmptyDiff(string Value);
         """);

      var emptyErrors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.EmptyEventCodeId).ToArray();

      await Assert.That(emptyErrors.Length).IsEqualTo(2);
   }

   [Test]
   public async Task UnprotectedSensitivePropertiesReportBA0007AndHonorProtections()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed record NestedContact(string HomeAddress);

         [AuditEvent("security.check")]
         public readonly partial record struct SecurityCheckEvent(
            string Password,
            string UserEmail,
            NestedContact Contact,
            [AuditRedact] string ApiKey,
            [AuditHash] string ClientIp,
            [AuditPersonalData] string PhoneNumber,
            [AuditIgnore] string AccessToken,
            [AuditAllowPlaintext] string PublicEmail);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnprotectedSensitivePropertyId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(3);
      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);
   }

   [Test]
   public async Task MissingTranslationReportsWarningBA0008WhenNotStrict()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr", DefaultLanguage = "en", Strict = false)]

         namespace Sample;

         [AuditEvent("i18n.warn", Template = "{Actor} acted")]
         [AuditTemplate("de", "{Actor} handelte")]
         public readonly partial record struct WarnI18nEvent(string Actor);
         """);

      var warnings = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MissingAuditTranslationId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(1);
      await Assert.That(warnings[0].GetMessage()).Contains("fr");
   }

   [Test]
   public async Task MissingTranslationReportsErrorBA0011WhenStrict()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.strict", Template = "{Actor} acted")]
         public readonly partial record struct StrictI18nEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MissingRequiredAuditTranslationId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage()).Contains("de");
   }

   [Test]
   public async Task UnknownPlaceholderReportsBA0009WhileEscapedBracesSucceed()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.placeholder", Template = "{{Literal}} {Actor} {DoesNotExist} {IgnoredProp}")]
         public readonly partial record struct PlaceholderEvent(string Actor, [AuditIgnore] string IgnoredProp);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
   }

   [Test]
   public async Task DuplicateTemplateLanguageAcrossInlinePartialAndAssemblyReportsBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.DupLangEvent), "de", "Assembly {Actor}")]

         namespace Sample;

         [AuditEvent("i18n.duplang", Template = "Inline {Actor}", DefaultLanguage = "en")]
         [AuditTemplate("EN", "Duplicate inline {Actor}")]
         [AuditTemplate("de", "Partial {Actor}")]
         public readonly partial record struct DupLangEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
   }
}
