using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Audit.Generator;

[Generator(LanguageNames.CSharp)]
public sealed partial class AuditGenerator : IIncrementalGenerator
{
   public const string GeneratorName = "Beskar.Audit.Generator";
   public const string GeneratorVersion = "11.0.0";

   public void Initialize(IncrementalGeneratorInitializationContext context)
   {
      var localizationProvider = context.CompilationProvider
         .Select(TransformAssemblyLocalization);

      var eventProvider = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            AuditEventAttributeFullName,
            predicate: static (node, _) => node is TypeDeclarationSyntax,
            transform: TransformEvent);

      var diffProvider = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            AuditDiffAttributeFullName,
            predicate: static (node, _) => node is TypeDeclarationSyntax,
            transform: TransformDiff);

      context.RegisterSourceOutput(
         eventProvider.Combine(localizationProvider),
         static (ctx, pair) => RenderEvent(ctx, pair.Right, pair.Left));

      context.RegisterSourceOutput(
         eventProvider.Collect().Combine(localizationProvider),
         static (ctx, pair) => RenderAssemblyOutputs(ctx, pair.Right, pair.Left));

      context.RegisterSourceOutput(
         diffProvider,
         static (ctx, maybeSpec) => RenderDiff(ctx, maybeSpec));

      context.RegisterPostInitializationOutput(static ctx =>
      {
         ctx.AddSource($"{GeneratorName}.g.cs", $"// Version {GeneratorVersion}\n");
      });
   }
}
