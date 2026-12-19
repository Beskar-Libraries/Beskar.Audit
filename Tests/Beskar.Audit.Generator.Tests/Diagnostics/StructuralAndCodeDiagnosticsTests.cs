extern alias Generator;

using System.Globalization;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using AuditGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Diagnostics;

public sealed class StructuralAndCodeDiagnosticsTests
{
   [Test]
   public async Task EventCodesDifferingOnlyByCaseDoNotReportBA0001()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("a.b")]
         public readonly partial record struct LowerCodeEvent(string Value);

         [AuditEvent("A.B")]
         public readonly partial record struct UpperCodeEvent(string Value);
         """);

      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task ThreeDuplicateEventCodesReportTwoBA0001DiagnosticsAndExcludeDuplicates()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("dup.triple")]
         public readonly partial record struct FirstTripleEvent(string Value);

         [AuditEvent("dup.triple")]
         public readonly partial record struct SecondTripleEvent(string Value);

         [AuditEvent("dup.triple")]
         public readonly partial record struct ThirdTripleEvent(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateEventCodeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var catalog = result.GeneratedSources["Beskar.Audit.EventCatalog.g.cs"];
      var extensions = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];

      await Assert.That(catalog).Contains("FirstTripleEvent");
      await Assert.That(catalog).DoesNotContain("SecondTripleEvent");
      await Assert.That(catalog).DoesNotContain("ThirdTripleEvent");
      await Assert.That(extensions).Contains("RecordFirstTripleAsync");
      await Assert.That(extensions).DoesNotContain("RecordSecondTripleAsync");
      await Assert.That(extensions).DoesNotContain("RecordThirdTripleAsync");
   }

   [Test]
   public async Task DuplicateEventCodesAcrossFilesNamespacesAndNestedTypesReportBA0001()
   {
      var file1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Alpha;

         [AuditEvent("shared.code")]
         public readonly partial record struct AlphaSharedEvent(string Value);
         """;

      var file2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Beta;

         public partial class Outer
         {
            [AuditEvent("shared.code")]
            public readonly partial record struct NestedSharedEvent(string Value);
         }
         """;

      var result = GeneratorTestHarness.RunGenerator(file1, file2);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.DuplicateEventCodeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("shared.code");
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("AlphaSharedEvent");
   }

   [Test]
   public async Task NonPartialInvalidEventSharingCodeDoesNotTriggerSpuriousBA0001()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("valid.code")]
         public readonly partial record struct ValidEvent(string Value);

         [AuditEvent("valid.code")]
         public readonly record struct NonPartialSameCodeEvent(string Value);
         """);

      var dupErrors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.DuplicateEventCodeId).ToArray();
      var partialErrors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.AuditEventMustBePartialId).ToArray();

      await Assert.That(dupErrors.Length).IsEqualTo(0);
      await Assert.That(partialErrors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task ThreeLevelNestingWithNonPartialOutermostContainerReportsBA0002()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public class NonPartialTop
         {
            public partial class PartialMiddle
            {
               [AuditEvent("nested.outer.nonpartial")]
               public readonly partial record struct DeepEvent(string Value);
            }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.AuditEventMustBePartialId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("NonPartialTop");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task ThreeLevelNestingWithNonPartialMiddleContainerReportsBA0002()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public partial class PartialTop
         {
            public class NonPartialMiddle
            {
               [AuditEvent("nested.middle.nonpartial")]
               public readonly partial record struct DeepEvent(string Value);
            }
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.AuditEventMustBePartialId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("NonPartialMiddle");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task NonPartialClassStructAndRecordClassEventsReportBA0002WithoutEmittingSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("np.class")]
         public sealed class NonPartialClassEvent
         {
            public string Value { get; set; } = string.Empty;
         }

         [AuditEvent("np.struct")]
         public struct NonPartialStructEvent
         {
            public string Value { get; set; }
         }

         [AuditEvent("np.recordclass")]
         public sealed record class NonPartialRecordClassEvent(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.AuditEventMustBePartialId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(3);
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task NonPartialOuterContainerForAuditDiffReportsBA0003WithoutEmittingSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public class NonPartialDiffContainer
         {
            [AuditDiff("diff.outer.nonpartial")]
            public sealed partial record InnerDiff(string Name);
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.AuditDiffMustBePartialId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("NonPartialDiffContainer");
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task NonPartialStructAuditDiffReportsBA0003WithoutEmittingSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditDiff("diff.struct.nonpartial")]
         public readonly record struct NonPartialStructDiff(string Name);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.AuditDiffMustBePartialId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task MultipleRoleMarkersOnNonPositionalPropertiesReportBA0004()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("role.nonpositional")]
         public sealed partial class NonPositionalRoleEvent
         {
            [AuditActor]
            public string FirstActor { get; set; } = string.Empty;

            [AuditActor]
            public string SecondActor { get; set; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("AuditActor");
   }

   [Test]
   public async Task MultipleRoleMarkersMixedPrimaryParamAndBodyPropertyReportBA0004()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("role.mixed")]
         public sealed partial record MixedRoleEvent([AuditTarget] string PrimaryTarget)
         {
            [AuditTarget]
            public string ExtraTarget { get; init; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("AuditTarget");
   }

   [Test]
   public async Task ThreeMarkersForSameRoleReportSingleBA0004AnchoredAtSecondMember()
   {
      const string source =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("role.triple")]
         public sealed partial class TripleSubjectEvent
         {
            [AuditSubject]
            public string FirstSubject { get; set; } = string.Empty;

            [AuditSubject]
            public string SecondSubject { get; set; } = string.Empty;

            [AuditSubject]
            public string ThirdSubject { get; set; } = string.Empty;
         }
         """;

      var result = GeneratorTestHarness.RunGenerator(source);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);

      var line = errors[0].Location.GetLineSpan().StartLinePosition.Line;
      var lines = source.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

      await Assert.That(lines[line]).Contains("SecondSubject");
   }

   [Test]
   public async Task StaticAndIndexerPropertiesWithRoleAttributesDoNotTriggerBA0004()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("role.static.indexer")]
         public sealed partial class StaticIndexerRoleEvent
         {
            [AuditActor]
            public string RealActor { get; set; } = string.Empty;

            [AuditActor]
            public static string StaticActor => "sys";

            [AuditActor]
            public string this[int index] => RealActor;
         }
         """);

      var errors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId).ToArray();

      await Assert.That(errors.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task AuditIgnorePlusDuplicateRoleStillReportsBA0004()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("role.ignored.dup")]
         public readonly partial record struct IgnoredDupRoleEvent(
            [AuditActor] string PrimaryActor,
            [AuditActor, AuditIgnore] string IgnoredActor);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task BaseAndDerivedDuplicateRoleReportsBA0004()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public class BaseRoleModel
         {
            [AuditActor]
            public string BaseActor { get; init; } = string.Empty;
         }

         [AuditEvent("role.inherited.dup")]
         public sealed partial class DerivedRoleEvent : BaseRoleModel
         {
            [AuditActor]
            public string DerivedActor { get; init; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.MultipleRoleMarkersId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("AuditActor");
   }

   [Test]
   public async Task RedactAndPersonalDataPairReportsBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("prot.redact.pii")]
         public readonly partial record struct RedactPiiEvent([AuditRedact, AuditPersonalData] string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task AllThreeProtectionAttributesCombinedReportSingleBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("prot.allthree")]
         public readonly partial record struct AllThreeProtectionEvent(
            [AuditRedact, AuditHash, AuditPersonalData] string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task ConflictingProtectionsOnNonPositionalPropertyReportBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("prot.nonpositional")]
         public sealed partial class NonPositionalProtectionEvent
         {
            [AuditRedact]
            [AuditPersonalData]
            public string Value { get; set; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
   }

   [Test]
   public async Task NonConflictingAttributeCombinationsDoNotReportBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("prot.valid.combos")]
         public readonly partial record struct ValidCombosEvent(
            [AuditRedact, AuditIgnore] string IgnoredSecret,
            [AuditPersonalData, AuditAllowPlaintext] string ExplicitPii,
            [AuditHash, AuditActor] string HashedActor);
         """);

      var errors = result.GeneratorDiagnostics.Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId).ToArray();

      await Assert.That(errors.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task InheritedConflictingProtectionAttributesReportBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public class BaseConflictModel
         {
            [AuditRedact, AuditHash]
            public string SecretToken { get; init; } = string.Empty;
         }

         [AuditEvent("prot.inherited.conflict")]
         public sealed partial class DerivedConflictEvent : BaseConflictModel
         {
            public string Action { get; init; } = string.Empty;
         }
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("SecretToken");
   }

   [Test]
   public async Task NestedDtoConflictingProtectionAttributesReportBA0005()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         public sealed record NestedConflictDto([AuditRedact, AuditPersonalData] string Email);

         [AuditEvent("prot.nested.conflict")]
         public sealed partial record OuterConflictEvent(NestedConflictDto? Nested);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.ConflictingProtectionAttributesId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(1);
      await Assert.That(errors[0].GetMessage(CultureInfo.InvariantCulture)).Contains("Email");
   }

   [Test]
   public async Task NullEventCodeReportsBA0006AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent(null!)]
         public readonly partial record struct NullCodeEvent(string Value);

         [AuditDiff(null!)]
         public sealed partial record NullCodeDiff(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.EmptyEventCodeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }

   [Test]
   public async Task ControlWhitespaceEventCodeReportsBA0006AndEmitsNoSource()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Sample;

         [AuditEvent("\t\r\n")]
         public readonly partial record struct WhitespaceEvent(string Value);

         [AuditDiff("\t\r\n")]
         public sealed partial record WhitespaceDiff(string Value);
         """);

      var errors = result.GeneratorDiagnostics
         .Where(static d => d.Id == AuditGenerator.EmptyEventCodeId && d.Severity == DiagnosticSeverity.Error)
         .ToArray();

      await Assert.That(errors.Length).IsEqualTo(2);
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsFalse();
      await Assert.That(result.GeneratedSources.Keys.Any(static k => k.EndsWith(".AuditDiff.g.cs", StringComparison.Ordinal))).IsFalse();
   }
}
