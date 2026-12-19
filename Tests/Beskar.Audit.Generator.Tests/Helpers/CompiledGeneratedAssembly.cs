extern alias Generator;

using System.Collections.Immutable;
using System.Reflection;
using System.Runtime.Loader;
using System.Text.Json;
using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using AuditSourceGenerator = Generator::Beskar.Audit.Generator.AuditGenerator;

namespace Beskar.Audit.Generator.Tests.Helpers;

public sealed class CompiledGeneratedAssembly : IDisposable
{
   private static readonly ImmutableArray<MetadataReference> FullReferences = BuildFullReferences();

   private readonly AssemblyLoadContext _loadContext;

   private CompiledGeneratedAssembly(
      AssemblyLoadContext loadContext,
      Assembly assembly,
      GeneratorRunResult runResult)
   {
      _loadContext = loadContext;
      Assembly = assembly;
      RunResult = runResult;
   }

   public Assembly Assembly { get; }

   public GeneratorRunResult RunResult { get; }

   public static CompiledGeneratedAssembly Compile(params string[] sources)
   {
      var parseOptions = new CSharpParseOptions(LanguageVersion.Preview);
      var trees = new SyntaxTree[sources.Length];

      for (var i = 0; i < sources.Length; i++)
      {
         trees[i] = CSharpSyntaxTree.ParseText(sources[i], parseOptions, path: $"DynamicSource{i}.cs");
      }

      var assemblyName = "DynamicAuditTest_" + Guid.NewGuid().ToString("N");
      var compilation = CSharpCompilation.Create(
         assemblyName: assemblyName,
         syntaxTrees: trees,
         references: FullReferences,
         options: new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));

      var generator = new AuditSourceGenerator().AsSourceGenerator();
      var driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         parseOptions: parseOptions,
         driverOptions: new GeneratorDriverOptions(default, trackIncrementalGeneratorSteps: true));

      driver = (CSharpGeneratorDriver)driver.RunGeneratorsAndUpdateCompilation(
         compilation,
         out var outputCompilation,
         out var generatorDiagnostics);

      var driverRunResult = driver.GetRunResult();
      var generatedSources = new Dictionary<string, string>(StringComparer.Ordinal);

      for (var i = 0; i < driverRunResult.GeneratedTrees.Length; i++)
      {
         var tree = driverRunResult.GeneratedTrees[i];
         generatedSources[Path.GetFileName(tree.FilePath)] = tree.GetText().ToString();
      }

      var compilationErrors = outputCompilation.GetDiagnostics()
         .Where(static d => d.Severity == DiagnosticSeverity.Error)
         .ToImmutableArray();

      var runResult = new GeneratorRunResult(
         generatorDiagnostics,
         compilationErrors,
         generatedSources,
         driverRunResult);

      using var peStream = new MemoryStream();
      var emitResult = outputCompilation.Emit(peStream);

      if (!emitResult.Success)
      {
         var errorText = string.Join(
            '\n',
            emitResult.Diagnostics
               .Where(static d => d.Severity == DiagnosticSeverity.Error)
               .Select(static d => d.ToString()));

         throw new InvalidOperationException($"Failed to emit generated assembly:\n{errorText}");
      }

      peStream.Position = 0;

      var loadContext = new AssemblyLoadContext(assemblyName, isCollectible: true);
      var loadedAssembly = loadContext.LoadFromStream(peStream);

      return new CompiledGeneratedAssembly(loadContext, loadedAssembly, runResult);
   }

   public Type GetRequiredType(string fullName)
      => Assembly.GetType(fullName, throwOnError: true)!;

   public void Dispose()
      => _loadContext.Unload();

   private static ImmutableArray<MetadataReference> BuildFullReferences()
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
      locations.Add(typeof(AuditRecorder).Assembly.Location);
      locations.Add(typeof(InMemoryAuditSink).Assembly.Location);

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
