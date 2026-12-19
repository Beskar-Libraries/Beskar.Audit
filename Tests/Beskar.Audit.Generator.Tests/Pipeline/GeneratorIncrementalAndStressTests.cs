extern alias Generator;

using System.Globalization;
using System.Text;
using Beskar.Audit.Generator.Tests.Helpers;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using AuditSourceGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;
using RoslynGeneratorRunResult = Microsoft.CodeAnalysis.GeneratorRunResult;

namespace Beskar.Audit.Generator.Tests.Pipeline;

public sealed class GeneratorIncrementalAndStressTests
{
   [Test]
   public async Task IncrementalPipelineCachesAuditDiffSpecOnUnrelatedEdits()
   {
      var diffSource =
         """
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;

         namespace CacheDiff;

         [AuditDiff("cache.diff.model", ScopeType = "tenant")]
         public sealed partial record CachedDiffModel(
            string Title,
            List<int> Scores,
            Dictionary<string, string> Labels,
            [AuditRedact] string Secret);
         """;

      var (run2, _) = RunTwoStepEdit(
         diffSource,
         "namespace CacheDiff; public static class Unrelated { public static int X => 1; }",
         "namespace CacheDiff; public static class Unrelated { public static int X => 2; }",
         editTreeIndex: 1);

      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Length).IsGreaterThan(0);
      await Assert.That(reasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   [Test]
   public async Task IncrementalPipelineCachesAssemblyLocalizationSpecOnUnrelatedEdits()
   {
      var eventSource =
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en", Strict = true)]
         [assembly: AuditEventTemplate(typeof(CacheLoc.LocEvent), "de", "DE {Actor}")]

         namespace CacheLoc;

         [AuditEvent("cache.loc.event", Template = "EN {Actor}")]
         public readonly partial record struct LocEvent(string Actor);
         """;

      var (run2, _) = RunTwoStepEdit(
         eventSource,
         "namespace CacheLoc; public static class Unrelated { public static string V => \"a\"; }",
         "namespace CacheLoc; public static class Unrelated { public static string V => \"b\"; }",
         editTreeIndex: 1);

      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Length).IsGreaterThan(0);
      await Assert.That(reasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   [Test]
   public async Task IncrementalPipelineCachesComplexEventSpecWithNestedObjectsCollectionsTemplatesAndDiagnostics()
   {
      var eventSource =
         """
         using System.Collections.Generic;
         using Beskar.Audit.Contracts.Attributes;

         namespace CacheComplex;

         public sealed record NestedItem(string Label, int Weight);

         public partial class OuterBox
         {
            [AuditEvent("cache.complex.event", Template = "EN {Actor}")]
            [AuditTemplate("de", "DE {Actor}")]
            public sealed partial record ComplexCachedEvent(
               [AuditScope("tenant")] string TenantId,
               [AuditActor] string Actor,
               string Password,
               List<NestedItem> Items,
               Dictionary<string, List<int>> Matrix,
               NestedItem? Detail);
         }
         """;

      var (run2, _) = RunTwoStepEdit(
         eventSource,
         "namespace CacheComplex; public static class Other { public static int N => 10; }",
         "namespace CacheComplex; public static class Other { public static int N => 20; }",
         editTreeIndex: 1);

      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Length).IsGreaterThan(0);
      await Assert.That(reasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   [Test]
   public async Task IncrementalPipelineInvalidatesWhenEventPropertyChanges()
   {
      var v1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvProp;

         [AuditEvent("inv.prop", Template = "{Actor}")]
         public readonly partial record struct InvPropEvent(string Actor);
         """;

      var v2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvProp;

         [AuditEvent("inv.prop", Template = "{Actor}")]
         public readonly partial record struct InvPropEvent(string Actor, int ExtraCount);
         """;

      var (run2, sources2) = RunTwoStepEdit(v1, "namespace InvProp; public static class Helper {}", v2, editTreeIndex: 0);
      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Any(static r => r == IncrementalStepRunReason.Modified)).IsTrue();
      await Assert.That(sources2["InvProp_InvPropEvent.AuditEvent.g.cs"]).Contains("extraCount");
   }

   [Test]
   public async Task IncrementalPipelineInvalidatesWhenEventAttributeOrProtectionChanges()
   {
      var v1 =
         """
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         namespace InvAttr;

         [AuditEvent("inv.attr", Severity = AuditSeverity.Info, Template = "{Actor}")]
         public readonly partial record struct InvAttrEvent(string Actor, string Note);
         """;

      var v2 =
         """
         using Beskar.Audit.Contracts.Attributes;
         using Beskar.Audit.Contracts.Enums;

         namespace InvAttr;

         [AuditEvent("inv.attr", Severity = AuditSeverity.Critical, Template = "{Actor}")]
         public readonly partial record struct InvAttrEvent(string Actor, [AuditRedact] string Note);
         """;

      var (run2, sources2) = RunTwoStepEdit(v1, "namespace InvAttr; public static class Helper {}", v2, editTreeIndex: 0);
      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Any(static r => r == IncrementalStepRunReason.Modified)).IsTrue();
      await Assert.That(sources2["InvAttr_InvAttrEvent.AuditEvent.g.cs"]).Contains("redactor.Redact");
   }

   [Test]
   public async Task IncrementalPipelineInvalidatesWhenAuditTemplateChanges()
   {
      var v1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvTpl;

         [AuditEvent("inv.tpl", Template = "EN {Actor}")]
         [AuditTemplate("de", "Alt {Actor}")]
         public readonly partial record struct InvTplEvent(string Actor);
         """;

      var v2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvTpl;

         [AuditEvent("inv.tpl", Template = "EN {Actor}")]
         [AuditTemplate("de", "Neu {Actor}")]
         public readonly partial record struct InvTplEvent(string Actor);
         """;

      var (run2, sources2) = RunTwoStepEdit(v1, "namespace InvTpl; public static class Helper {}", v2, editTreeIndex: 0);
      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Any(static r => r == IncrementalStepRunReason.Modified)).IsTrue();
      await Assert.That(sources2["InvTpl_InvTplEvent.AuditEvent.g.cs"]).Contains("Neu ");
   }

   [Test]
   public async Task IncrementalPipelineInvalidatesWhenAssemblyEventTemplateOrSupportedLanguagesChange()
   {
      var eventFile =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvAsm;

         [AuditEvent("inv.asm", Template = "EN {Actor}")]
         public readonly partial record struct InvAsmEvent(string Actor);
         """;

      var asmV1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de")]
         [assembly: AuditEventTemplate(typeof(InvAsm.InvAsmEvent), "de", "V1 {Actor}")]
         """;

      var asmV2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         [assembly: AuditSupportedLanguages("en", "de", "fr")]
         [assembly: AuditEventTemplate(typeof(InvAsm.InvAsmEvent), "de", "V2 {Actor}")]
         """;

      var (run2, sources2) = RunTwoStepEdit(eventFile, asmV1, asmV2, editTreeIndex: 1);
      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Any(static r => r == IncrementalStepRunReason.Modified)).IsTrue();
      await Assert.That(sources2["InvAsm_InvAsmEvent.AuditEvent.g.cs"]).Contains("V2 ");
      await Assert.That(sources2["Beskar.Audit.EventCatalog.g.cs"]).Contains("\"fr\"");
   }

   [Test]
   public async Task IncrementalPipelineInvalidatesWhenAuditDiffPropertyChanges()
   {
      var v1 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvDiff;

         [AuditDiff("inv.diff")]
         public sealed partial record InvDiffModel(string Name);
         """;

      var v2 =
         """
         using Beskar.Audit.Contracts.Attributes;

         namespace InvDiff;

         [AuditDiff("inv.diff")]
         public sealed partial record InvDiffModel(string Name, int Counter);
         """;

      var (run2, sources2) = RunTwoStepEdit(v1, "namespace InvDiff; public static class Helper {}", v2, editTreeIndex: 0);
      var reasons = GetTrackedOutputReasons(run2);

      await Assert.That(reasons.Any(static r => r == IncrementalStepRunReason.Modified)).IsTrue();
      await Assert.That(sources2["InvDiff_InvDiffModel.AuditDiff.g.cs"]).Contains("\"counter\"");
   }

   [Test]
   public async Task LargeSchemaStressTestExercisesHeapGrowthAndEnforcesThreeSpaceLfFormatting()
   {
      var sb = new StringBuilder(16384);

      sb.AppendLine("using System;");
      sb.AppendLine("using System.Collections.Generic;");
      sb.AppendLine("using Beskar.Audit.Contracts.Attributes;");
      sb.AppendLine("using Beskar.Audit.Contracts.Enums;");
      sb.AppendLine();
      sb.AppendLine("[assembly: AuditSupportedLanguages(\"en\", \"de\", DefaultLanguage = \"en\", Strict = true)]");
      sb.AppendLine();
      sb.AppendLine("namespace Stress;");
      sb.AppendLine();
      sb.AppendLine("public sealed record LeafInfo(string Code, int Count, DateOnly CreatedOn);");
      sb.AppendLine("public sealed record MidInfo(string Name, LeafInfo Leaf, List<string> Tags);");
      sb.AppendLine("public sealed record TopInfo(string Label, MidInfo Mid, Dictionary<string, int> Metrics);");
      sb.AppendLine();
      sb.AppendLine("[AuditEvent(\"stress.giant\", Template = \"Giant {Actor} {Prop01} {Prop65}\")]");
      sb.AppendLine("[AuditTemplate(\"de\", \"Riese {Actor} {Prop01} {Prop65}\")]");
      sb.AppendLine("public sealed partial class GiantSchemaEvent");
      sb.AppendLine("{");
      sb.AppendLine("   [AuditScope(\"tenant\")]");
      sb.AppendLine("   public string TenantId { get; set; } = string.Empty;");
      sb.AppendLine("   [AuditActor, AuditEntity(\"user\")]");
      sb.AppendLine("   public string Actor { get; set; } = string.Empty;");
      sb.AppendLine("   public TopInfo? Hierarchy { get; set; }");

      for (var i = 1; i <= 65; i++)
      {
         var num = i.ToString("00", CultureInfo.InvariantCulture);

         if (i % 5 == 0)
         {
            sb.AppendLine($"   [AuditPersonalData]");
            sb.AppendLine($"   public string Prop{num} {{ get; set; }} = string.Empty;");
         }
         else if (i % 4 == 0)
         {
            sb.AppendLine($"   [AuditRedact]");
            sb.AppendLine($"   public string Prop{num} {{ get; set; }} = string.Empty;");
         }
         else if (i % 3 == 0)
         {
            sb.AppendLine($"   public int Prop{num} {{ get; set; }}");
         }
         else
         {
            sb.AppendLine($"   public string Prop{num} {{ get; set; }} = string.Empty;");
         }
      }

      sb.AppendLine("}");
      sb.AppendLine();

      for (var e = 1; e <= 20; e++)
      {
         var num = e.ToString("00", CultureInfo.InvariantCulture);
         sb.AppendLine($"[AuditEvent(\"stress.batch.ev{num}\", Template = \"Batch {num} {{Actor}} {{Target}}\")]");
         sb.AppendLine($"[AuditTemplate(\"de\", \"Stapel {num} {{Actor}} {{Target}}\")]");
         sb.AppendLine($"public readonly partial record struct BatchEvent{num}([AuditScope(\"tenant\")] string TenantId, [AuditActor, AuditEntity(\"user\")] string Actor, [AuditTarget, AuditEntity(\"item\")] string Target, int Step);");
         sb.AppendLine();
      }

      sb.AppendLine("[AuditDiff(\"stress.giant.diff\", ScopeType = \"tenant\")]");
      sb.AppendLine("public sealed partial class GiantDiffModel");
      sb.AppendLine("{");

      for (var i = 1; i <= 40; i++)
      {
         var num = i.ToString("00", CultureInfo.InvariantCulture);
         sb.AppendLine($"   public string Field{num} {{ get; set; }} = string.Empty;");
      }

      sb.AppendLine("}");

      var result = GeneratorTestHarness.RunGenerator(sb.ToString());

      await Assert.That(result.DriverRunResult.Results[0].Exception).IsNull();
      await Assert.That(result.GeneratorDiagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error).ToArray().Length).IsEqualTo(0);
      await Assert.That(result.CompilationDiagnostics.Length).IsEqualTo(0);
      await Assert.That(result.GeneratedSources["Stress_GiantSchemaEvent.AuditEvent.g.cs"].Length).IsGreaterThan(8000);
      await Assert.That(result.GeneratedSources["Beskar.Audit.EventCatalog.g.cs"].Length).IsGreaterThan(8000);
      await Assert.That(result.GeneratedSources["Beskar.Audit.RecorderExtensions.g.cs"].Length).IsGreaterThan(8000);
      await Assert.That(result.GeneratedSources["Stress_GiantDiffModel.AuditDiff.g.cs"].Length).IsGreaterThan(4000);

      foreach (var (fileName, content) in result.GeneratedSources)
      {
         await Assert.That(content.IndexOf('\r')).IsEqualTo(-1);
         await Assert.That(content.IndexOf('\t')).IsEqualTo(-1);

         var lines = content.Split('\n');

         for (var i = 0; i < lines.Length; i++)
         {
            var line = lines[i];
            var leadingSpaces = 0;

            while (leadingSpaces < line.Length && line[leadingSpaces] == ' ')
            {
               leadingSpaces++;
            }

            if (leadingSpaces > 0)
            {
               await Assert.That(leadingSpaces % 3).IsEqualTo(0);
            }
         }
      }
   }

   private static (RoslynGeneratorRunResult Step2Result, IReadOnlyDictionary<string, string> Step2Sources) RunTwoStepEdit(
      string source0,
      string source1,
      string replacementText,
      int editTreeIndex)
   {
      var compilation1 = GeneratorTestHarness.CreateContractsOnlyCompilation(source0, source1);
      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview),
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = (CSharpGeneratorDriver)driver.RunGenerators(compilation1);

      var treeToReplace = compilation1.SyntaxTrees[editTreeIndex];
      var updatedTree = CSharpSyntaxTree.ParseText(replacementText, new CSharpParseOptions(LanguageVersion.Preview), path: treeToReplace.FilePath);
      var compilation2 = compilation1.ReplaceSyntaxTree(treeToReplace, updatedTree);

      driver = (CSharpGeneratorDriver)driver.RunGenerators(compilation2);
      var runResult = driver.GetRunResult();
      var sources = new Dictionary<string, string>(StringComparer.Ordinal);

      for (var i = 0; i < runResult.GeneratedTrees.Length; i++)
      {
         var tree = runResult.GeneratedTrees[i];
         sources[Path.GetFileName(tree.FilePath)] = tree.GetText().ToString();
      }

      return (runResult.Results[0], sources);
   }

   private static IncrementalStepRunReason[] GetTrackedOutputReasons(RoslynGeneratorRunResult result)
      => result.TrackedOutputSteps
         .SelectMany(static kv => kv.Value)
         .SelectMany(static step => step.Outputs)
         .Select(static output => output.Reason)
         .ToArray();
}
