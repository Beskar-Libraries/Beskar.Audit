using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Models;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditDiffRenderer(SourceProductionContext context) : CodeRenderer(context)
{
   public required AuditDiffSpec Spec { get; init; }

   public required string GeneratorName { get; init; }

   public required string GeneratorVersion { get; init; }

   protected override string Render()
   {
      var writer = new CodeTextWriter(stackalloc char[1024], stackalloc char[128]);

      try
      {
         AuditCodeFormattingHelper.WriteGeneratorHeader(ref writer, GeneratorName, GeneratorVersion);

         var selfInterface = $"global::Beskar.Audit.Contracts.Interfaces.IAuditDiffable<{Spec.Header.SelfTypeName}>";
         AuditCodeFormattingHelper.OpenTypeContainers(ref writer, Spec.Header, selfInterface);

         WriteConstantsAndInterfaceProperties(ref writer, selfInterface);
         WriteDiffJsonMethod(ref writer);

         AuditCodeFormattingHelper.CloseTypeContainers(ref writer, Spec.Header);

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private void WriteConstantsAndInterfaceProperties(ref CodeTextWriter writer, string selfInterface)
   {
      var codeLiteral = AuditCodeFormattingHelper.FormatLiteral(Spec.Code);
      var categoryLiteral = AuditCodeFormattingHelper.FormatLiteral(Spec.Category);
      var scopeTypeExpr = Spec.DefaultScopeType is null
         ? "null"
         : AuditCodeFormattingHelper.FormatLiteral(Spec.DefaultScopeType);

      writer.WriteLineInterpolated($"public const string DiffEventCode = {codeLiteral};");
      writer.WriteLineInterpolated($"public const int DiffEventVersion = {Spec.Version};");
      writer.WriteLineInterpolated($"public const string DiffCategory = {categoryLiteral};");
      writer.WriteLineInterpolated($"public static global::Beskar.Audit.Contracts.Enums.AuditSeverity DiffSeverity => (global::Beskar.Audit.Contracts.Enums.AuditSeverity){Spec.Severity};");
      writer.WriteLineInterpolated($"public static string? DefaultScopeType => {scopeTypeExpr};");
      writer.WriteLine();

      writer.WriteLineInterpolated($"static string {selfInterface}.DiffEventCode => DiffEventCode;");
      writer.WriteLineInterpolated($"static int {selfInterface}.DiffEventVersion => DiffEventVersion;");
      writer.WriteLineInterpolated($"static string {selfInterface}.DiffCategory => DiffCategory;");
      writer.WriteLineInterpolated($"static global::Beskar.Audit.Contracts.Enums.AuditSeverity {selfInterface}.DiffSeverity => DiffSeverity;");
      writer.WriteLineInterpolated($"static string? {selfInterface}.DefaultScopeType => DefaultScopeType;");
      writer.WriteLine();
   }

   private void WriteDiffJsonMethod(ref CodeTextWriter writer)
   {
      writer.WriteLine("public static int WriteDiffJson(");
      writer.UpIndent();
      writer.WriteLine("global::System.Text.Json.Utf8JsonWriter writer,");
      writer.WriteLineInterpolated($"in {Spec.Header.SelfTypeName} before,");
      writer.WriteLineInterpolated($"in {Spec.Header.SelfTypeName} after,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null,");
      writer.WriteLine("string? subjectId = null)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("var __changed = 0;");
      writer.WriteLine();

      var props = Spec.Properties.Array;
      var varCounter = 0;
      var needsSeqEq = false;
      var needsDictEq = false;

      for (var i = 0; i < props.Length; i++)
      {
         var property = props[i];

         if (property.IsIgnored)
         {
            continue;
         }

         if (property.TypeKind.Kind is AuditPropertyTypeKind.Array or AuditPropertyTypeKind.List or AuditPropertyTypeKind.HashSet)
         {
            needsSeqEq = true;
         }
         else if (property.TypeKind.Kind == AuditPropertyTypeKind.StringDictionary)
         {
            needsDictEq = true;
         }

         var equalityExpr = AuditJsonEmissionHelper.GetEqualityExpression(
            $"before.{property.Name}",
            $"after.{property.Name}",
            property.TypeFqn,
            property.TypeKind);

         writer.WriteLineInterpolated($"if (!({equalityExpr}))");
         writer.OpenBody();
         writer.WriteLine("__changed++;");
         writer.WriteLineInterpolated($"writer.WritePropertyName({AuditCodeFormattingHelper.FormatLiteral(property.JsonName)});");
         writer.WriteLine("writer.WriteStartObject();");

         AuditJsonEmissionHelper.WriteJsonProperty(
            ref writer,
            "before",
            $"before.{property.Name}",
            property,
            "subjectId",
            ref varCounter);

         AuditJsonEmissionHelper.WriteJsonProperty(
            ref writer,
            "after",
            $"after.{property.Name}",
            property,
            "subjectId",
            ref varCounter);

         writer.WriteLine("writer.WriteEndObject();");
         writer.CloseBody();
         writer.WriteLine();
      }

      writer.WriteLine("return __changed;");
      writer.CloseBody();

      AuditJsonEmissionHelper.WriteDiffEqualityHelpers(ref writer, needsSeqEq, needsDictEq);
   }
}
