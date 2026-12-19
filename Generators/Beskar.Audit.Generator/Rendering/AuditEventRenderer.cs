using System.Globalization;
using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Models;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditEventRenderer(SourceProductionContext context) : CodeRenderer(context)
{
   public required AuditEventSpec Spec { get; init; }

   public required AuditAssemblyLocalizationSpec Localization { get; init; }

   public required string GeneratorName { get; init; }

   public required string GeneratorVersion { get; init; }

   protected override string Render()
   {
      var writer = new CodeTextWriter(stackalloc char[1024], stackalloc char[128]);

      try
      {
         AuditCodeFormattingHelper.WriteGeneratorHeader(ref writer, GeneratorName, GeneratorVersion);

         var safeSelfName = AuditCodeFormattingHelper.EscapeIdentifier(Spec.Header.SelfTypeName);
         var selfInterface = $"global::Beskar.Audit.Contracts.Interfaces.IAuditEvent<{safeSelfName}>";
         AuditCodeFormattingHelper.OpenTypeContainers(ref writer, Spec.Header, selfInterface);

         WriteConstantsAndInterfaceProperties(ref writer, selfInterface);
         WriteExtractMetadata(ref writer, out var subjectIdExpression);
         WritePayloadJson(ref writer, subjectIdExpression);
         WriteFormatMessage(ref writer);
         WriteTryReadPayloadJson(ref writer, safeSelfName);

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

      writer.WriteLineInterpolated($"public const string EventCode = {codeLiteral};");
      writer.WriteLineInterpolated($"public const int EventVersion = {Spec.Version};");
      writer.WriteLineInterpolated($"public const string EventCategory = {categoryLiteral};");
      writer.WriteLineInterpolated($"public static global::Beskar.Audit.Contracts.Enums.AuditSeverity DefaultSeverity => (global::Beskar.Audit.Contracts.Enums.AuditSeverity){Spec.Severity};");
      writer.WriteLine();

      writer.WriteLineInterpolated($"static string {selfInterface}.EventCode => EventCode;");
      writer.WriteLineInterpolated($"static int {selfInterface}.EventVersion => EventVersion;");
      writer.WriteLineInterpolated($"static string {selfInterface}.EventCategory => EventCategory;");
      writer.WriteLineInterpolated($"static global::Beskar.Audit.Contracts.Enums.AuditSeverity {selfInterface}.DefaultSeverity => DefaultSeverity;");
      writer.WriteLine();
   }

   private void WriteExtractMetadata(ref CodeTextWriter writer, out string subjectIdExpression)
   {
      var props = Spec.Properties.Array;

      AuditPropertySpec? scopeProp = null;
      AuditPropertySpec? actorProp = null;
      AuditPropertySpec? targetProp = null;
      AuditPropertySpec? subjectProp = null;

      for (var i = 0; i < props.Length; i++)
      {
         var p = props[i];

         if (scopeProp is null && p.IsScope) scopeProp = p;
         if (actorProp is null && p.IsActor) actorProp = p;
         if (targetProp is null && p.IsTarget) targetProp = p;
         if (subjectProp is null && p.IsSubject) subjectProp = p;
      }

      subjectProp ??= (targetProp is { IsPersonalData: false, IsIgnored: false } ? targetProp : null)
         ?? (actorProp is { IsPersonalData: false, IsIgnored: false } ? actorProp : null);

      var scopeTypeExpr = scopeProp is not null
         ? AuditCodeFormattingHelper.FormatLiteral(scopeProp.ExplicitScopeType ?? Spec.DefaultScopeType ?? Spec.Category)
         : Spec.DefaultScopeType is not null
            ? AuditCodeFormattingHelper.FormatLiteral(Spec.DefaultScopeType)
            : "null";

      var scopeIdPlainExpr = EmitMetadataRoleExpression(scopeProp, withRedactor: false);
      var actorIdPlainExpr = EmitMetadataRoleExpression(actorProp, withRedactor: false);
      var targetIdPlainExpr = EmitMetadataRoleExpression(targetProp, withRedactor: false);
      var subjectIdPlainExpr = EmitMetadataRoleExpression(subjectProp, withRedactor: false);

      var scopeIdRedactedExpr = EmitMetadataRoleExpression(scopeProp, withRedactor: true);
      var actorIdRedactedExpr = EmitMetadataRoleExpression(actorProp, withRedactor: true);
      var targetIdRedactedExpr = EmitMetadataRoleExpression(targetProp, withRedactor: true);
      subjectIdExpression = EmitMetadataRoleExpression(subjectProp, withRedactor: true);

      writer.WriteLine("public global::Beskar.Audit.Contracts.Primitives.AuditEventMetadata ExtractMetadata()");
      writer.UpIndent();
      writer.WriteLineInterpolated($"=> new global::Beskar.Audit.Contracts.Primitives.AuditEventMetadata({scopeTypeExpr}, {scopeIdPlainExpr}, {actorIdPlainExpr}, {targetIdPlainExpr}, {subjectIdPlainExpr});");
      writer.DownIndent();
      writer.WriteLine();

      writer.WriteLine("public global::Beskar.Audit.Contracts.Primitives.AuditEventMetadata ExtractMetadata(global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor)");
      writer.UpIndent();
      writer.WriteLineInterpolated($"=> new global::Beskar.Audit.Contracts.Primitives.AuditEventMetadata({scopeTypeExpr}, {scopeIdRedactedExpr}, {actorIdRedactedExpr}, {targetIdRedactedExpr}, {subjectIdExpression});");
      writer.DownIndent();
      writer.WriteLine();
   }

   private static string EmitMetadataRoleExpression(AuditPropertySpec? property, bool withRedactor)
   {
      if (property is null || property.IsIgnored || property.IsPersonalData)
      {
         return "null";
      }

      var rawExpr = AuditCodeFormattingHelper.EmitToInvariantString(
         "this." + AuditCodeFormattingHelper.EscapeIdentifier(property.Name),
         property.TypeKind);

      if (property.IsRedacted)
      {
         if (property.RedactMode == 4)
         {
            return "null";
         }

         if (withRedactor)
         {
            var maskLiteral = AuditCodeFormattingHelper.FormatLiteral(property.RedactMask);
            return $"redactor.Redact({rawExpr}, (global::Beskar.Audit.Contracts.Enums.AuditRedactionMode){property.RedactMode}, {maskLiteral})";
         }

         return property.RedactMode == 0
            ? $"({rawExpr} is null ? null : {AuditCodeFormattingHelper.FormatLiteral(property.RedactMask)})"
            : "null";
      }

      if (property.IsHashed)
      {
         return withRedactor ? $"redactor.Hash({rawExpr})" : "null";
      }

      return rawExpr;
   }

   private void WritePayloadJson(ref CodeTextWriter writer, string subjectIdExpression)
   {
      writer.WriteLine("public void WritePayloadJson(");
      writer.UpIndent();
      writer.WriteLine("global::System.Text.Json.Utf8JsonWriter writer,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null)");
      writer.DownIndent();
      writer.OpenBody();

      if (AuditCodeFormattingHelper.HasPersonalDataRecursive(Spec.Properties))
      {
         writer.WriteLineInterpolated($"string? __subjectId = {subjectIdExpression};");
         writer.WriteLine();
      }

      var props = Spec.Properties.Array;
      var varCounter = 0;

      for (var i = 0; i < props.Length; i++)
      {
         var property = props[i];

         if (property.IsIgnored)
         {
            continue;
         }

         AuditJsonEmissionHelper.WriteJsonProperty(
            ref writer,
            property.JsonName,
            "this." + AuditCodeFormattingHelper.EscapeIdentifier(property.Name),
            property,
            "__subjectId",
            ref varCounter);
      }

      writer.CloseBody();
      writer.WriteLine();
   }

   private void WriteFormatMessage(ref CodeTextWriter writer)
   {
      var merged = AuditCodeFormattingHelper.MergeEventTemplates(Spec, Localization, out var effectiveDefaultLang);

      writer.WriteLine("public string? FormatMessage(global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor)");

      if (merged.Count == 0)
      {
         writer.UpIndent();
         writer.WriteLine("=> null;");
         writer.DownIndent();
         writer.WriteLine();

         writer.WriteLine("public string? FormatMessage(");
         writer.UpIndent();
         writer.WriteLine("string? language,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
         writer.WriteLine("bool isPersistedRead = false,");
         writer.WriteLine("bool revealPersonalData = false)");
         writer.WriteLine("=> null;");
         writer.DownIndent();
         writer.WriteLine();

         writer.WriteLine("public string? FormatMessage(");
         writer.UpIndent();
         writer.WriteLine("global::System.Globalization.CultureInfo? culture,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
         writer.WriteLine("bool isPersistedRead = false,");
         writer.WriteLine("bool revealPersonalData = false)");
         writer.WriteLine("=> null;");
         writer.DownIndent();
         writer.WriteLine();
         return;
      }

      writer.UpIndent();
      writer.WriteLine("=> FormatMessage((string?)null, redactor, isPersistedRead: false, revealPersonalData: false);");
      writer.DownIndent();
      writer.WriteLine();

      writer.WriteLine("public string? FormatMessage(");
      writer.UpIndent();
      writer.WriteLine("string? language,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
      writer.WriteLine("bool isPersistedRead = false,");
      writer.WriteLine("bool revealPersonalData = false)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("var __lang = string.IsNullOrWhiteSpace(language) ? string.Empty : language.Trim().Replace('_', '-').ToLowerInvariant();");
      writer.WriteLine();

      writer.WriteLine("while (__lang.Length > 0)");
      writer.OpenBody();

      writer.WriteLine("switch (__lang)");
      writer.OpenBody();

      for (var i = 0; i < merged.Count; i++)
      {
         var (lang, template) = merged[i];
         var expr = AuditCodeFormattingHelper.BuildTemplateExpression(template, Spec.Properties, localizedMode: true);
         var langLiteral = AuditCodeFormattingHelper.FormatLiteral(lang);

         writer.WriteLineInterpolated($"case {langLiteral}:");
         writer.UpIndent();
         writer.WriteLineInterpolated($"return {expr};");
         writer.DownIndent();
      }

      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("var __dash = __lang.LastIndexOf('-');");
      writer.WriteLine("__lang = __dash > 0 ? __lang.Substring(0, __dash) : string.Empty;");

      writer.CloseBody();
      writer.WriteLine();

      string? fallbackTemplate = null;

      for (var i = 0; i < merged.Count; i++)
      {
         if (string.Equals(merged[i].Language, effectiveDefaultLang, StringComparison.Ordinal))
         {
            fallbackTemplate = merged[i].Template;
            break;
         }
      }

      fallbackTemplate ??= merged[0].Template;
      var fallbackExpr = AuditCodeFormattingHelper.BuildTemplateExpression(fallbackTemplate, Spec.Properties, localizedMode: true);

      writer.WriteLineInterpolated($"return {fallbackExpr};");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("public string? FormatMessage(");
      writer.UpIndent();
      writer.WriteLine("global::System.Globalization.CultureInfo? culture,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor redactor,");
      writer.WriteLine("bool isPersistedRead = false,");
      writer.WriteLine("bool revealPersonalData = false)");
      writer.WriteLine("=> FormatMessage(culture?.Name, redactor, isPersistedRead, revealPersonalData);");
      writer.DownIndent();
      writer.WriteLine();
   }

   private void WriteTryReadPayloadJson(ref CodeTextWriter writer, string safeSelfName)
   {
      writer.WriteLineInterpolated($"public static bool TryReadPayloadJson(");
      writer.UpIndent();
      writer.WriteLine("global::System.ReadOnlySpan<byte> utf8Json,");
      writer.WriteLineInterpolated($"out {safeSelfName} value,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("value = default!;");
      writer.WriteLine();
      writer.WriteLine("if (utf8Json.IsEmpty)");
      writer.OpenBody();
      writer.WriteLine("return false;");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("try");
      writer.OpenBody();

      writer.WriteLine("var reader = new global::System.Text.Json.Utf8JsonReader(utf8Json);");
      writer.WriteLine();
      writer.WriteLine("if (!reader.Read() || reader.TokenType != global::System.Text.Json.JsonTokenType.StartObject)");
      writer.OpenBody();
      writer.WriteLine("return false;");
      writer.CloseBody();
      writer.WriteLine();

      var readCounter = 0;

      AuditJsonEmissionHelper.WriteObjectReaderBody(
         ref writer,
         safeSelfName,
         Spec.HasPositionalConstructor,
         Spec.ConstructorParameterNames,
         Spec.Properties,
         "value",
         ref readCounter);

      writer.WriteLine();
      writer.WriteLine("return true;");
      writer.CloseBody();
      writer.WriteLine("catch");
      writer.OpenBody();
      writer.WriteLine("value = default!;");
      writer.WriteLine("return false;");
      writer.CloseBody();

      writer.CloseBody();

      if (AuditCodeFormattingHelper.HasParsableStringRecursive(Spec.Properties))
      {
         writer.WriteLine();
         writer.WriteLine("private static bool __TryParse<T>(string? s, [global::System.Diagnostics.CodeAnalysis.MaybeNullWhen(false)] out T value)");
         writer.UpIndent();
         writer.WriteLine("where T : global::System.IParsable<T>");
         writer.WriteLine("=> T.TryParse(s, global::System.Globalization.CultureInfo.InvariantCulture, out value);");
         writer.DownIndent();
      }

      if (AuditCodeFormattingHelper.HasFormattableRecursive(Spec.Properties))
      {
         writer.WriteLine();
         writer.WriteLine("private static string? __FormatInvariant<T>(T value)");
         writer.UpIndent();
         writer.WriteLine("where T : global::System.IFormattable?");
         writer.WriteLine("=> value is null ? null : value.ToString(null, global::System.Globalization.CultureInfo.InvariantCulture);");
         writer.DownIndent();
      }
   }
}
