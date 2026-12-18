extern alias Generator;

using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using AuditSourceGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorPipelineAndCompilationTests
{
   [Test]
   public async Task ContractsOnlyCompilationGeneratesZeroErrorCodeForAllTypeShapes()
   {
      var result = GeneratorTestHarness.RunGenerator(
         """
         using System;
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en")]
         [assembly: AuditEventTemplate(typeof(Demo.OuterContainer.NestedEvent), "de", "Verschachtelt {Name}")]

         namespace Demo;

         public enum SampleKind : byte { Alpha = 0, Beta = 1 }

         public readonly record struct CustomCode(string Value) : IParsable<CustomCode>
         {
            public static CustomCode Parse(string s, IFormatProvider? provider) => new(s);
            public static bool TryParse(string? s, IFormatProvider? provider, out CustomCode result)
            {
               result = new CustomCode(s ?? string.Empty);
               return s is not null;
            }
            public override string ToString() => Value;
         }

         public sealed record ChildDetail(string Label, int Count);

         [AuditEvent("demo.alltypes", Severity = AuditSeverity.Notice, Template = "All {Name}", ScopeType = "tenant")]
         [AuditTemplate("de", "Alle {Name}")]
         public sealed partial record class AllTypesEvent(
            [AuditScope("tenant")] string TenantId,
            [AuditActor, AuditEntity("user")] string ActorId,
            [AuditTarget, AuditEntity("item")] string TargetId,
            [AuditPropertyName("display_name")] string Name,
            bool Enabled,
            int IntVal,
            long LongVal,
            short ShortVal,
            byte ByteVal,
            uint UintVal,
            ulong UlongVal,
            double DoubleVal,
            float FloatVal,
            decimal DecimalVal,
            Guid GuidVal,
            DateTime DateTimeVal,
            DateTimeOffset DateTimeOffsetVal,
            TimeSpan Duration,
            DateOnly DateVal,
            TimeOnly TimeVal,
            SampleKind Kind,
            CustomCode Code,
            int? NullableInt,
            string[] Tags,
            List<int> Scores,
            HashSet<string> Flags,
            Dictionary<string, int> Metrics,
            ChildDetail? Detail,
            string OptionalNote = "default-note");

         [AuditEvent("demo.struct", Template = "Struct {Id}")]
         [AuditTemplate("de", "Struktur {Id}")]
         public partial struct MutableStructEvent
         {
            public string Id { get; set; }
         }

         [AuditEvent("demo.class", Template = "Class {Id}")]
         [AuditTemplate("de", "Klasse {Id}")]
         internal sealed partial class InternalClassEvent
         {
            public string Id { get; set; } = string.Empty;
         }

         public partial class OuterContainer
         {
            [AuditEvent("demo.nested", Template = "Nested {Name}")]
            public readonly partial record struct NestedEvent(string Name);
         }

         [AuditDiff("demo.settings.diff", ScopeType = "tenant")]
         public sealed partial record SettingsSnapshot(
            string Title,
            string[] Roles,
            HashSet<string> Permissions,
            Dictionary<string, string> Labels,
            [AuditRedact] string Secret,
            [AuditHash] string Fingerprint,
            [AuditPersonalData] string OwnerEmail,
            [AuditIgnore] string InternalNote);
         """);

      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources.ContainsKey("Beskar.Audit.EventCatalog.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("Beskar.Audit.RecorderExtensions.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("Demo_OuterContainer_NestedEvent.AuditEvent.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources.ContainsKey("Demo_SettingsSnapshot.AuditDiff.g.cs")).IsTrue();
      await Assert.That(result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"]).DoesNotContain("InternalClassEvent");
   }

   [Test]
   public async Task IncrementalPipelineCachesSpecTransformsOnUnrelatedSourceEdits()
   {
      var eventSource =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace CacheDemo;

         [AuditEvent("cache.item.updated", Template = "{Actor} updated {ItemId}")]
         public readonly partial record struct CacheItemUpdatedEvent(
            [AuditScope("tenant")] string TenantId,
            [AuditActor] string Actor,
            [AuditTarget] string ItemId);
         """;

      var helperV1 = "namespace CacheDemo; public static class UnrelatedHelper { public static int Value => 1; }";
      var helperV2 = "namespace CacheDemo; public static class UnrelatedHelper { public static int Value => 2; }";

      var compilation1 = GeneratorTestHarness.CreateContractsOnlyCompilation(eventSource, helperV1);
      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview),
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = (CSharpGeneratorDriver)driver.RunGenerators(compilation1);

      var treeToReplace = compilation1.SyntaxTrees[1];
      var updatedTree = CSharpSyntaxTree.ParseText(helperV2, new CSharpParseOptions(LanguageVersion.Preview), path: treeToReplace.FilePath);
      var compilation2 = compilation1.ReplaceSyntaxTree(treeToReplace, updatedTree);

      driver = (CSharpGeneratorDriver)driver.RunGenerators(compilation2);
      var runResult = driver.GetRunResult().Results[0];

      var trackedOutputs = runResult.TrackedOutputSteps
         .SelectMany(static kv => kv.Value)
         .SelectMany(static step => step.Outputs)
         .ToArray();

      await Assert.That(trackedOutputs.Length).IsGreaterThan(0);
      await Assert.That(trackedOutputs.All(static o => o.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }
}
