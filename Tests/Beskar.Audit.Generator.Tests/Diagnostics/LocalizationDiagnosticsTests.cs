extern alias Generator;

using System.Globalization;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using AuditGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Diagnostics;

public sealed class LocalizationDiagnosticsTests
{
   [Test]
   public async Task EventWithZeroTemplatesDoesNotReportBA0008OrBA0011EvenWhenStrict()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr", DefaultLanguage = "en", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.notemplate")]
         public readonly partial record struct NoTemplateEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task TemplatesProvidedOnlyViaAuditTemplateSatisfySupportedLanguages()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.attronly")]
         [AuditTemplate("en", "{Actor} joined")]
         [AuditTemplate("de", "{Actor} trat bei")]
         public readonly partial record struct AttrOnlyEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task TemplatesProvidedOnlyViaAssemblyAuditEventTemplateSatisfySupportedLanguages()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en", Strict = true)]
         [assembly: AuditEventTemplate(typeof(Sample.AssemblyOnlyEvent), "en", "{Actor} joined")]
         [assembly: AuditEventTemplate(typeof(Sample.AssemblyOnlyEvent), "de", "{Actor} trat bei")]

         namespace Sample;

         [AuditEvent("i18n.assemblyonly")]
         public readonly partial record struct AssemblyOnlyEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task LanguageTagNormalizationMatchesUnderscoreAndCaseVariants()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en-US", "de-DE", DefaultLanguage = "EN_us", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.norm", Template = "{Actor} ok")]
         [AuditTemplate("DE_de", "{Actor} gut")]
         public readonly partial record struct NormalizedLangEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task EventLevelDefaultLanguageOverrideSatisfiesDeclaredLanguage()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.override", Template = "{Actor} erstellt", DefaultLanguage = "de")]
         [AuditTemplate("en", "{Actor} created")]
         public readonly partial record struct OverrideDefaultLangEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task MultipleMissingLanguagesReportOneDiagnosticPerMissingLanguage()
   {
      var nonStrictResult = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr", "es", DefaultLanguage = "en", Strict = false)]

         namespace Sample;

         [AuditEvent("i18n.multimiss.warn", Template = "{Actor} acted")]
         public readonly partial record struct MultiMissWarnEvent(string Actor);
         """);

      var strictResult = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr", "es", DefaultLanguage = "en", Strict = true)]

         namespace Sample;

         [AuditEvent("i18n.multimiss.err", Template = "{Actor} acted")]
         public readonly partial record struct MultiMissErrorEvent(string Actor);
         """);

      var warnings = nonStrictResult.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MissingAuditTranslationId && d.Severity == DiagnosticSeverity.Warning)
         .ToArray();

      var errors = strictResult.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MissingRequiredAuditTranslationId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(warnings.Length).IsEqualTo(3);
      await Assert.That(errors.Length).IsEqualTo(3);
   }

   [Test]
   public async Task UnknownPlaceholderInAuditTemplateAndAssemblyTemplateReportsBA0009()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.PlaceholderTargetEvent), "fr", "{Actor} -> {MissingFr}")]

         namespace Sample;

         [AuditEvent("i18n.ph.sources", Template = "{Actor} ok")]
         [AuditTemplate("de", "{Actor} -> {MissingDe}")]
         public readonly partial record struct PlaceholderTargetEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(errors.Any(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("MissingDe"))).IsTrue();
      await Assert.That(errors.Any(static d => d.GetMessage(CultureInfo.InvariantCulture).Contains("MissingFr"))).IsTrue();
   }

   [Test]
   public async Task PlaceholderMatchingIsCaseInsensitive()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.ph.case", Template = "{actor} updated {TARGET}")]
         public readonly partial record struct CasePlaceholderEvent(string Actor, string Target);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task AuditPropertyNameJsonAliasInTemplateReportsBA0009WhileClrNameSucceeds()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.ph.alias", Template = "{DisplayName} / {display_name}")]
         public readonly partial record struct AliasPlaceholderEvent([AuditPropertyName("display_name")] string DisplayName);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("display_name");
   }

   [Test]
   public async Task PlaceholderEdgeSyntaxFormatSpecifierNumericEmptyAndUnclosedDoNotReportBA0009()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.ph.edges", Template = "{Amount:C} {0} {} {Actor")]
         public readonly partial record struct EdgeSyntaxEvent(string Actor, decimal Amount);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task UnderscorePrefixedPlaceholderValidatesAgainstPropertyName()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.ph.underscore", Template = "{_Valid} {_Unknown}")]
         public sealed partial class UnderscorePlaceholderEvent
         {
            public string _Valid { get; set; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("_Unknown");
   }

   [Test]
   public async Task TripleBraceUnknownPlaceholderReportsBA0009WhileQuadrupleBraceDoesNot()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.ph.braces", Template = "{{{Unknown}}} {{{{AlsoNotPlaceholder}}}}")]
         public readonly partial record struct BracePlaceholderEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.UnknownTemplatePlaceholderId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Unknown");
   }

   [Test]
   public async Task DuplicateAuditTemplateOnSameTypeReportsBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.dup.type")]
         [AuditTemplate("de", "First {Actor}")]
         [AuditTemplate("de", "Second {Actor}")]
         public readonly partial record struct DupTypeTemplateEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("de");
   }

   [Test]
   public async Task DuplicateAssemblyAuditEventTemplateReportsBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.DupAssemblyEvent), "fr", "First {Actor}")]
         [assembly: AuditEventTemplate(typeof(Sample.DupAssemblyEvent), "fr", "Second {Actor}")]

         namespace Sample;

         [AuditEvent("i18n.dup.assembly")]
         public readonly partial record struct DupAssemblyEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("fr");
   }

   [Test]
   public async Task LanguageNormalizationCollisionReportsBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.dup.norm")]
         [AuditTemplate("en_US", "First {Actor}")]
         [AuditTemplate("en-us", "Second {Actor}")]
         public readonly partial record struct NormCollisionEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("en-us");
   }

   [Test]
   public async Task DuplicateAuditTemplateAcrossSplitPartialFilesReportsBA0010()
   {
      var file1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("i18n.dup.partial")]
         [AuditTemplate("de", "File1 {Actor}")]
         public readonly partial record struct SplitDupEvent(string Actor);
         """;

      var file2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditTemplate("DE", "File2 {Actor}")]
         public readonly partial record struct SplitDupEvent;
         """;

      var result = GeneratorTestHarness.RunGenerator(file1, file2);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task AssemblyTemplateCollidingWithInlineTemplateReportsBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.InlineAssemblyDupEvent), "en", "Assembly {Actor}")]

         namespace Sample;

         [AuditEvent("i18n.dup.inlineasm", Template = "Inline {Actor}")]
         public readonly partial record struct InlineAssemblyDupEvent(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("en");
   }

   [Test]
   public async Task SameLanguageOnTwoDifferentEventsDoesNotReportBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.EventAlpha), "de", "Alpha {Actor}")]
         [assembly: AuditEventTemplate(typeof(Sample.EventBeta), "de", "Beta {Actor}")]

         namespace Sample;

         [AuditEvent("i18n.diff.a", Template = "Alpha {Actor}")]
         public readonly partial record struct EventAlpha(string Actor);

         [AuditEvent("i18n.diff.b", Template = "Beta {Actor}")]
         public readonly partial record struct EventBeta(string Actor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateAuditTemplateLanguageId)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task EmptyAndWhitespaceTemplateLanguagesAreSkippedWithoutBA0010()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditEventTemplate(typeof(Sample.EmptyLangEvent), "   ", "Ignored {Actor}")]
         [assembly: AuditEventTemplate(typeof(Sample.EmptyLangEvent), "", "Ignored2 {Actor}")]

         namespace Sample;

         [AuditEvent("i18n.emptylang", Template = "Valid {Actor}")]
         [AuditTemplate("", "Ignored3 {Actor}")]
         [AuditTemplate(" \t ", "Ignored4 {Actor}")]
         public readonly partial record struct EmptyLangEvent(string Actor);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }
}
