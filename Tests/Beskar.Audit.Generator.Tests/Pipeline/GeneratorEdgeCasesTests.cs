using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorEdgeCasesTests
{
   [Test]
   public async Task GlobalNamespaceEventAndDiffCompileWithZeroErrors()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         [AuditEvent("global.ping")]
         public readonly partial record struct GlobalPingEvent(string Payload);

         [AuditDiff("global.diff")]
         public sealed partial record GlobalDiffModel(string Name, int Count);
         """);

      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);
      await Assert.That(result.GeneratedSources.ContainsKey("GlobalPingEvent.AuditEvent.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("GlobalDiffModel.AuditDiff.g.cs")).IsTrue();
   }

   [Test]
   public async Task MultipleClrTypesSharingSameScopeNameGenerateDisambiguatedFacades()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System;
         using Beskar.Audit.Contracts.Attributes;

         namespace FacadeCollision;

         [AuditEvent("guild.string.action")]
         public readonly partial record struct StringGuildEvent([AuditScope("guild")] string GuildId, string Note);

         [AuditEvent("guild.guid.action")]
         public readonly partial record struct GuidGuildEvent([AuditScope("guild")] Guid GuildId, string Note);
         """);

      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);

      var recorderExt = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];
      await Assert.That(recorderExt).Contains("GuildAuditScope_String");
      await Assert.That(recorderExt).Contains("GuildAuditScope_Guid");
   }

   [Test]
   public async Task ReservedKeywordAndCollisionParameterNamesCompileCleanly()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Keywords;

         [AuditEvent("kw.test")]
         public readonly partial record struct KeywordParamsEvent(
            [AuditScope] string Event,
            string Class,
            string Params,
            string ExtraFields,
            string SeverityOverride,
            string Ct,
            string Recorder);
         """);

      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);

      var recorderExt = result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"];
      await Assert.That(recorderExt).Contains("@class");
      await Assert.That(recorderExt).Contains("@params");
      await Assert.That(recorderExt).Contains("ct2");
   }

   [Test]
   public async Task PartialTypeTemplatesSplitAcrossMultipleFilesMergeCleanly()
   {
      var file1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "es", Strict = true)]

         namespace Split;

         [AuditEvent("split.moved", Template = "{Actor} moved {Target}")]
         public readonly partial record struct SplitMovedEvent(string Actor, string Target);
         """;

      var file2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace Split;

         [AuditTemplate("de", "{Actor} hat {Target} verschoben")]
         [AuditTemplate("es", "{Actor} movió {Target}")]
         public readonly partial record struct SplitMovedEvent;
         """;

      var result = GeneratorTestHarness.RunGenerator(file1, file2);

      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);

      var generatedEvent = result.GeneratedSources["Split_SplitMovedEvent.AuditEvent.g.cs"];
      await Assert.That(generatedEvent).Contains("case \"de\":");
      await Assert.That(generatedEvent).Contains("case \"es\":");
      await Assert.That(generatedEvent).Contains("case \"en\":");
   }

   [Test]
   public async Task NullablePrimitivesAndCollectionsCompileAndHandleNullBranches()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System;
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         namespace Nullables;

         public sealed record NullableNested(string? Label);

         [AuditEvent("nullables.event")]
         public sealed partial record NullableEverythingEvent(
            int? IntVal,
            long? LongVal,
            Guid? GuidVal,
            DateTime? DateVal,
            DateTimeOffset? OffsetVal,
            TimeSpan? SpanVal,
            DateOnly? DateOnlyVal,
            TimeOnly? TimeOnlyVal,
            AuditSeverity? SeverityVal,
            string? TextVal,
            string[]? ArrayVal,
            List<int?>? ListVal,
            Dictionary<string, string?>? DictVal,
            NullableNested? NestedVal);
         """);

      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(string.Join(" | ", result.CompilationDiagnostics.Select(static d => d.ToString()))).IsEqualTo(string.Empty);
   }
}
