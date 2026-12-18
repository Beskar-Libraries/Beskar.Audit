using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorCodegenEdgeTests
{
   [Test]
   public async Task ValueTypeCollectionsEmitCompilableSerializer()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         namespace Demo;

         [AuditEvent("demo.enum.collections", Template = "Count")]
         public readonly partial record struct EnumCollectionEvent(
            List<AuditSeverity> Severities,
            AuditSeverity[] SeverityArray,
            Dictionary<string, AuditSeverity> NamedSeverities);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task ReservedKeywordPropertyNamesEmitCompilableCode()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Demo;

         [AuditEvent("demo.keywords", Template = "Keyword")]
         public readonly partial record struct KeywordPropertyEvent(
            [AuditActor] string @event,
            string @class);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task NullableEnumDefaultParameterEmitsCompilableFacade()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         namespace Demo;

         [AuditEvent("demo.nullable.enum", Template = "Enum")]
         public readonly partial record struct NullableEnumDefaultEvent(
            [AuditScope("guild")] string GuildId,
            AuditSeverity? MinimumSeverity = AuditSeverity.Warning);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task AliasedAuditPropertyNameDoesNotEmitDuplicateSwitchCase()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Demo;

         [AuditEvent("demo.aliased.names", Template = "Renamed")]
         public readonly partial record struct AliasedPropertyEvent(
            [AuditPropertyName("name")] string DisplayName,
            [AuditPropertyName("legacy_name")] string Name);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task DistinctNamespacesWithCollidingUnderscoreNamesDoNotCrashHintNames()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace A.B
         {
            [AuditEvent("demo.ns.dot", Template = "{X}")]
            public readonly partial record struct ItemEvent(string X);
         }

         namespace A_B
         {
            [AuditEvent("demo.ns.underscore", Template = "{X}")]
            public readonly partial record struct ItemEvent(string X);
         }
         """);

      await Assert.That(result.DriverRunResult.Results[0].Exception).IsNull();
      await Assert.That(result.GeneratorDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.Count(static kv => kv.Key.EndsWith(".AuditEvent.g.cs", StringComparison.Ordinal))).IsEqualTo(2);
   }

   [Test]
   public async Task ScopeFacadesWithNullableAndNonNullableStringDoNotCollide()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Demo;

         [AuditEvent("demo.scope.nonnull", Template = "{GuildId}")]
         public readonly partial record struct NonNullScopeEvent([AuditScope("guild")] string GuildId);

         [AuditEvent("demo.scope.nullable", Template = "{GuildId}")]
         public readonly partial record struct NullableScopeEvent([AuditScope("guild")] string? GuildId);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
   }

   [Test]
   public async Task GenericAuditEventEitherCompilesCleanlyOrReportsGeneratorDiagnostic()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Demo;

         [AuditEvent("demo.generic", Template = "{Id}")]
         public sealed partial record GenericAuditEvent<T>(string Id, T Value);
         """);

      var hasGeneratorError = result.GeneratorDiagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error);
      var compilesCleanly = result.CompilationDiagnostics.Length == 0;

      await Assert.That(hasGeneratorError || compilesCleanly).IsTrue();
   }

   [Test]
   public async Task NonPartialOuterContainerReportsPartialDiagnosticInsteadOfBrokenCode()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Demo;

         public sealed class NonPartialOuter
         {
            [AuditEvent("demo.nested.nonpartial", Template = "{X}")]
            public readonly partial record struct InnerEvent(string X);
         }
         """);

      await Assert.That(result.GeneratorDiagnostics.Any(static d => d.Id == "BA0002")).IsTrue();
   }

   [Test]
   public async Task UserNamespaceStartingWithSystemSerializesNestedDtoAsJsonObject()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace SystemMetrics;

         public sealed record MetricPoint(string Label, int Count);

         [AuditEvent("metrics.recorded", Template = "{Id}")]
         public readonly partial record struct MetricRecordedEvent(string Id, MetricPoint Point);
         """);

      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);

      var generated = result.GeneratedSources["SystemMetrics_MetricRecordedEvent.AuditEvent.g.cs"];

      await Assert.That(generated).Contains("WriteStartObject");
      await Assert.That(generated).Contains("\"label\"");
      await Assert.That(generated).Contains("\"count\"");
   }
}
