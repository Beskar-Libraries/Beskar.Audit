extern alias Generator;

using System.Collections.Immutable;
using System.Text.Json;
using Beskar.Audit.Contracts.Attributes;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using AuditSourceGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Helpers;

public static class GeneratorTestHarness
{
   private static readonly ImmutableArray<MetadataReference> ContractsOnlyReferences = BuildReferences();

   public static CSharpCompilation CreateContractsOnlyCompilation(params string[] sources)
   {
      var parseOptions = new CSharpParseOptions(LanguageVersion.Preview);
      var trees = new SyntaxTree[sources.Length];

      for (var i = 0; i < sources.Length; i++)
      {
         trees[i] = CSharpSyntaxTree.ParseText(sources[i], parseOptions, path: $"Source{i}.cs");
      }

      return CSharpCompilation.Create(
         assemblyName: "GeneratorTestAssembly",
         syntaxTrees: trees,
         references: ContractsOnlyReferences,
         options: new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));
   }

   public static GeneratorRunResult RunGenerator(params string[] sources)
   {
      var compilation = CreateContractsOnlyCompilation(sources);
      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: new CSharpParseOptions(LanguageVersion.Preview),
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = (CSharpGeneratorDriver)driver.RunGeneratorsAndUpdateCompilation(
         compilation,
         out var outputCompilation,
         out var generatorDiagnostics);

      var runResult = driver.GetRunResult();
      var generatedSources = new Dictionary<string, string>(StringComparer.Ordinal);

      for (var i = 0; i < runResult.GeneratedTrees.Length; i++)
      {
         var tree = runResult.GeneratedTrees[i];
         var fileName = Path.GetFileName(tree.FilePath);
         generatedSources[fileName] = tree.GetText().ToString();
      }

      var compilationErrors = outputCompilation.GetDiagnostics()
         .Where(static d => d.Severity == DiagnosticSeverity.Error)
         .ToImmutableArray();

      return new GeneratorRunResult(
         generatorDiagnostics,
         compilationErrors,
         generatedSources,
         runResult);
   }

   private static ImmutableArray<MetadataReference> BuildReferences()
   {
      var locations = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      var trustedAssemblies = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;

      if (!string.IsNullOrEmpty(trustedAssemblies))
      {
         var paths = trustedAssemblies.Split(Path.PathSeparator);

         for (var i = 0; i < paths.Length; i++)
         {
            var path = paths[i];
            var fileName = Path.GetFileName(path);

            if (fileName.StartsWith("System.", StringComparison.OrdinalIgnoreCase)
               || fileName.Equals("netstandard.dll", StringComparison.OrdinalIgnoreCase)
               || fileName.Equals("mscorlib.dll", StringComparison.OrdinalIgnoreCase))
            {
               locations.Add(path);
            }
         }
      }

      locations.Add(typeof(object).Assembly.Location);
      locations.Add(typeof(Utf8JsonWriter).Assembly.Location);
      locations.Add(typeof(AuditEventAttribute).Assembly.Location);

      var references = ImmutableArray.CreateBuilder<MetadataReference>(locations.Count);

      foreach (var location in locations)
      {
         if (!string.IsNullOrEmpty(location) && File.Exists(location))
         {
            references.Add(MetadataReference.CreateFromFile(location));
         }
      }

      return references.ToImmutable();
   }
}
