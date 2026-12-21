using System.Globalization;
using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Models;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditEventCatalogRenderer(SourceProductionContext context) : CodeRenderer(context)
{
   public required IReadOnlyList<AuditEventSpec> Events { get; init; }

   public required AuditAssemblyLocalizationSpec Localization { get; init; }

   public required string GeneratorName { get; init; }

   public required string GeneratorVersion { get; init; }

   protected override string Render()
   {
      var distinct = DeduplicateAndSort(Events);
      var eventLanguages = new Dictionary<string, string[]>(StringComparer.Ordinal);
      var allLanguages = new HashSet<string>(StringComparer.Ordinal);

      var declared = Localization.DeclaredLanguages.Array;

      for (var i = 0; i < declared.Length; i++)
      {
         allLanguages.Add(declared[i]);
      }

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var merged = AuditCodeFormattingHelper.MergeEventTemplates(ev, Localization, out _);
         var langs = new string[merged.Count];

         for (var j = 0; j < merged.Count; j++)
         {
            langs[j] = merged[j].Language;
            allLanguages.Add(merged[j].Language);
         }

         eventLanguages[ev.Code] = langs;
      }

      var sortedLanguages = new List<string>(allLanguages);
      sortedLanguages.Sort(StringComparer.Ordinal);

      if (sortedLanguages.Count == 0)
      {
         sortedLanguages.Add(Localization.DefaultLanguage);
      }

      var entityMap = CollectEntityExtractors(distinct);
      var propertyAliases = CollectPropertyAliases(distinct);
      var personalDataFields = CollectPersonalDataFields(distinct);

      var writer = new CodeTextWriter(stackalloc char[2048], stackalloc char[128]);

      try
      {
         AuditCodeFormattingHelper.WriteGeneratorHeader(ref writer, GeneratorName, GeneratorVersion);

         writer.WriteNamespace("Beskar.Audit.Generated");

         writer.WriteLine("/// <summary>Zero-reflection compile-time catalog, localized formatter, and entity extractor factory for all [AuditEvent] types in this assembly.</summary>");
         writer.WriteLine("internal static class AuditEventCatalog");
         writer.OpenBody();

         WriteMetadataProperties(ref writer, distinct, eventLanguages, sortedLanguages);
         WriteTryGetDescriptor(ref writer, distinct);
         WriteFormatRecordMethods(ref writer, distinct);
         WriteAcceptLanguageMethod(ref writer);
         WriteTranslationCoverageMethods(ref writer);
         WriteFormatRecordLocalizedMethod(ref writer, propertyAliases.Count > 0, personalDataFields.Count > 0);
         WriteEntityExtractorFactory(ref writer, entityMap);
         WriteResolvePropertyAlias(ref writer, propertyAliases);
         WriteIsPersonalDataField(ref writer, personalDataFields);
         WriteFindPlaceholderEnd(ref writer);
         WriteNestedAdapters(ref writer, entityMap);

         writer.CloseBody();

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private void WriteMetadataProperties(
      ref CodeTextWriter writer,
      List<AuditEventSpec> distinct,
      Dictionary<string, string[]> eventLanguages,
      List<string> sortedLanguages)
   {
      var langLiterals = new string[sortedLanguages.Count];

      for (var i = 0; i < sortedLanguages.Count; i++)
      {
         langLiterals[i] = AuditCodeFormattingHelper.FormatLiteral(sortedLanguages[i]);
      }

      writer.WriteLine("/// <summary>Singleton <see cref=\"global::Beskar.Audit.Contracts.Interfaces.IAuditEventCatalog\"/> instance for dependency injection.</summary>");
      writer.WriteLine("public static global::Beskar.Audit.Contracts.Interfaces.IAuditEventCatalog Instance { get; } = new CatalogAdapter();");
      writer.WriteLine();

      writer.WriteLineInterpolated($"public static string DefaultLanguage => {AuditCodeFormattingHelper.FormatLiteral(Localization.DefaultLanguage)};");
      writer.WriteLine();

      writer.WriteLineInterpolated($"public static global::System.Collections.Generic.IReadOnlyList<string> SupportedLanguages {{ get; }} = [{string.Join(", ", langLiterals)}];");
      writer.WriteLine();

      writer.WriteLine("public static global::System.Collections.Generic.IReadOnlyList<global::Beskar.Audit.Contracts.Models.AuditEventDescriptor> All { get; } =");
      writer.WriteLine("[");
      writer.UpIndent();

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var fieldNames = new List<string>();
         var entityPairs = new List<string>();
         var props = ev.Properties.Array;
         string? scopeType = null;

         for (var j = 0; j < props.Length; j++)
         {
            var p = props[j];

            if (scopeType is null && p.IsScope)
            {
               scopeType = p.ExplicitScopeType;
            }

            if (p.IsIgnored)
            {
               continue;
            }

            fieldNames.Add(AuditCodeFormattingHelper.FormatLiteral(p.JsonName));

            if (!string.IsNullOrWhiteSpace(p.EntityType))
            {
               entityPairs.Add($"[{AuditCodeFormattingHelper.FormatLiteral(p.JsonName)}] = {AuditCodeFormattingHelper.FormatLiteral(p.EntityType!)}");
            }
         }

         scopeType ??= ev.DefaultScopeType ?? ev.Category;

         var evLangs = eventLanguages[ev.Code];
         var evLangLiterals = new string[evLangs.Length];

         for (var j = 0; j < evLangs.Length; j++)
         {
            evLangLiterals[j] = AuditCodeFormattingHelper.FormatLiteral(evLangs[j]);
         }

         var hasPii = AuditCodeFormattingHelper.HasPersonalDataRecursive(ev.Properties) ? "true" : "false";
         var hasRedact = AuditCodeFormattingHelper.HasRedactionRecursive(ev.Properties) ? "true" : "false";
         var templateLiteral = ev.Template is null ? "null" : AuditCodeFormattingHelper.FormatLiteral(ev.Template);
         var entityDictExpr = entityPairs.Count == 0
            ? "null"
            : $"new global::System.Collections.Generic.Dictionary<string, string>(global::System.StringComparer.OrdinalIgnoreCase) {{ {string.Join(", ", entityPairs)} }}";

         writer.WriteLineInterpolated(
            $"new global::Beskar.Audit.Contracts.Models.AuditEventDescriptor({AuditCodeFormattingHelper.FormatLiteral(ev.Code)}, {ev.Version}, {AuditCodeFormattingHelper.FormatLiteral(ev.Category)}, (global::Beskar.Audit.Contracts.Enums.AuditSeverity){ev.Severity}, {AuditCodeFormattingHelper.FormatLiteral(scopeType)}, {templateLiteral}, {hasPii}, {hasRedact}, [{string.Join(", ", fieldNames)}], [{string.Join(", ", evLangLiterals)}], {entityDictExpr}),");
      }

      writer.DownIndent();
      writer.WriteLine("];");
      writer.WriteLine();
   }

   private static void WriteTryGetDescriptor(ref CodeTextWriter writer, List<AuditEventSpec> distinct)
   {
      writer.WriteLine("public static bool TryGetDescriptor(string eventCode, out global::Beskar.Audit.Contracts.Models.AuditEventDescriptor? descriptor)");
      writer.OpenBody();

      writer.WriteLine("switch (eventCode)");
      writer.OpenBody();

      for (var i = 0; i < distinct.Count; i++)
      {
         writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(distinct[i].Code)}:");
         writer.UpIndent();
         writer.WriteLineInterpolated($"descriptor = All[{i}];");
         writer.WriteLine("return true;");
         writer.DownIndent();
      }

      writer.WriteLine("default:");
      writer.UpIndent();
      writer.WriteLine("descriptor = null;");
      writer.WriteLine("return false;");
      writer.DownIndent();

      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();
   }

   private void WriteFormatRecordMethods(ref CodeTextWriter writer, List<AuditEventSpec> distinct)
   {
      writer.WriteLine("public static string? FormatRecord(");
      writer.UpIndent();
      writer.WriteLine("global::Beskar.Audit.Contracts.Models.AuditRecord record,");
      writer.WriteLine("string? language = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor? redactor = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditUpcasterPipeline? upcasters = null)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("var effRedactor = redactor ?? FallbackRedactor.Instance;");
      writer.WriteLine("var revealPii = protector is not null;");
      writer.WriteLine();

      writer.WriteLine("switch (record.EventCode)");
      writer.OpenBody();

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var merged = AuditCodeFormattingHelper.MergeEventTemplates(ev, Localization, out _);
         var hasPersistedFormatter = AuditCodeFormattingHelper.GetNonStringProtectedTemplateProperties(ev, merged).Count > 0;
         var varName = $"__ev_{i.ToString(CultureInfo.InvariantCulture)}";

         writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(ev.Code)}:");
         writer.UpIndent();

         if (hasPersistedFormatter)
         {
            var utf8Var = $"__utf8_{i.ToString(CultureInfo.InvariantCulture)}";
            writer.WriteLineInterpolated($"var {utf8Var} = record.PayloadUtf8;");
            writer.WriteLineInterpolated($"if (upcasters is not null && record.EventVersion < {ev.FullTypeName}.EventVersion)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"{utf8Var} = upcasters.Upcast(record.EventCode, record.EventVersion, {ev.FullTypeName}.EventVersion, {utf8Var});");
            writer.CloseBody();
            writer.WriteLineInterpolated($"return {ev.FullTypeName}.__FormatPersisted({utf8Var}.Span, language, effRedactor, protector) ?? record.Message;");
         }
         else
         {
            writer.WriteLineInterpolated($"if (record.TryReadPayload<{ev.FullTypeName}>(out var {varName}, upcasters, protector))");
            writer.OpenBody();
            writer.WriteLineInterpolated($"return {varName}.FormatMessage(language, effRedactor, isPersistedRead: true, revealPersonalData: revealPii) ?? record.Message;");
            writer.CloseBody();
            writer.WriteLine("return record.Message;");
         }

         writer.DownIndent();
      }

      writer.WriteLine("default:");
      writer.UpIndent();
      writer.WriteLine("return record.Message;");
      writer.DownIndent();

      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("public static string? FormatRecord(");
      writer.UpIndent();
      writer.WriteLine("global::Beskar.Audit.Contracts.Models.AuditRecord record,");
      writer.WriteLine("global::System.Globalization.CultureInfo? culture,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor? redactor = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditUpcasterPipeline? upcasters = null)");
      writer.WriteLine("=> FormatRecord(record, culture?.Name, redactor, protector, upcasters);");
      writer.DownIndent();
      writer.WriteLine();
   }

   private static void WriteAcceptLanguageMethod(ref CodeTextWriter writer)
   {
      writer.WriteLine("public static string? FormatRecordForAcceptLanguage(");
      writer.UpIndent();
      writer.WriteLine("global::Beskar.Audit.Contracts.Models.AuditRecord record,");
      writer.WriteLine("string? acceptLanguageHeader,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor? redactor = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditUpcasterPipeline? upcasters = null)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("if (string.IsNullOrWhiteSpace(acceptLanguageHeader))");
      writer.OpenBody();
      writer.WriteLine("return FormatRecord(record, DefaultLanguage, redactor, protector, upcasters);");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("if (TryGetDescriptor(record.EventCode, out var desc) && desc is not null && desc.Languages is { Count: > 0 } available)");
      writer.OpenBody();
      writer.WriteLine("var best = ResolveBestAcceptLanguage(acceptLanguageHeader, available);");
      writer.WriteLine();
      writer.WriteLine("if (best is not null)");
      writer.OpenBody();
      writer.WriteLine("return FormatRecord(record, best, redactor, protector, upcasters);");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("return FormatRecord(record, DefaultLanguage, redactor, protector, upcasters);");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteTranslationCoverageMethods(ref CodeTextWriter writer)
   {
      writer.WriteLine("public static global::Beskar.Audit.Contracts.Models.AuditTranslationCoverage GetTranslationCoverage(string language)");
      writer.OpenBody();

      writer.WriteLine("var normalized = string.IsNullOrWhiteSpace(language) ? DefaultLanguage : language.Trim().Replace('_', '-').ToLowerInvariant();");
      writer.WriteLine("var total = 0;");
      writer.WriteLine("var missing = new global::System.Collections.Generic.List<string>();");
      writer.WriteLine();

      writer.WriteLine("for (var i = 0; i < All.Count; i++)");
      writer.OpenBody();
      writer.WriteLine("var desc = All[i];");
      writer.WriteLine();
      writer.WriteLine("if (desc.Languages is not { Count: > 0 } langs)");
      writer.OpenBody();
      writer.WriteLine("continue;");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("total++;");
      writer.WriteLine("var matched = false;");
      writer.WriteLine();
      writer.WriteLine("for (var k = 0; k < langs.Count; k++)");
      writer.OpenBody();
      writer.WriteLine("if (string.Equals(langs[k], normalized, global::System.StringComparison.Ordinal))");
      writer.OpenBody();
      writer.WriteLine("matched = true;");
      writer.WriteLine("break;");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("if (!matched)");
      writer.OpenBody();
      writer.WriteLine("missing.Add(desc.EventCode);");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("return new global::Beskar.Audit.Contracts.Models.AuditTranslationCoverage(normalized, total - missing.Count, total, missing);");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("public static global::System.Collections.Generic.IReadOnlyList<global::Beskar.Audit.Contracts.Models.AuditTranslationCoverage> GetTranslationCoverage()");
      writer.OpenBody();
      writer.WriteLine("var report = new global::System.Collections.Generic.List<global::Beskar.Audit.Contracts.Models.AuditTranslationCoverage>(SupportedLanguages.Count);");
      writer.WriteLine();
      writer.WriteLine("for (var i = 0; i < SupportedLanguages.Count; i++)");
      writer.OpenBody();
      writer.WriteLine("report.Add(GetTranslationCoverage(SupportedLanguages[i]));");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("return report;");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteFormatRecordLocalizedMethod(
      ref CodeTextWriter writer,
      bool hasPropertyAliases,
      bool hasPersonalDataFields)
   {
      writer.WriteLine("public static string FormatRecordLocalized(");
      writer.UpIndent();
      writer.WriteLine("global::Beskar.Audit.Contracts.Models.AuditRecord record,");
      writer.WriteLine("global::System.Func<string, string?> templateResolver,");
      writer.WriteLine("global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null)");
      writer.DownIndent();
      writer.OpenBody();

      writer.WriteLine("var tpl = templateResolver(record.EventCode);");

      if (hasPropertyAliases)
      {
         writer.WriteLine("var usedDescriptorFallback = false;");
      }

      writer.WriteLine();
      writer.WriteLine("if (string.IsNullOrEmpty(tpl))");
      writer.OpenBody();
      writer.WriteLine("if (TryGetDescriptor(record.EventCode, out var desc) && desc is not null && !string.IsNullOrEmpty(desc.Template))");
      writer.OpenBody();
      writer.WriteLine("tpl = desc.Template;");

      if (hasPropertyAliases)
      {
         writer.WriteLine("usedDescriptorFallback = true;");
      }

      writer.CloseBody();
      writer.WriteLine("else");
      writer.OpenBody();
      writer.WriteLine("return record.Message ?? record.EventCode;");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("var values = new global::System.Collections.Generic.Dictionary<string, string>(global::System.StringComparer.OrdinalIgnoreCase);");
      writer.WriteLine("try");
      writer.OpenBody();
      writer.WriteLine("var reader = new global::System.Text.Json.Utf8JsonReader(record.PayloadUtf8.Span);");
      writer.WriteLine();
      writer.WriteLine("if (reader.Read() && reader.TokenType == global::System.Text.Json.JsonTokenType.StartObject)");
      writer.OpenBody();
      writer.WriteLine("while (reader.Read())");
      writer.OpenBody();
      writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.EndObject) break;");
      writer.WriteLine("if (reader.TokenType != global::System.Text.Json.JsonTokenType.PropertyName) continue;");
      writer.WriteLine();
      writer.WriteLine("var key = reader.GetString() ?? string.Empty;");
      writer.WriteLine("if (!reader.Read()) break;");
      writer.WriteLine();
      writer.WriteLine("var value = reader.TokenType switch");
      writer.OpenBody();
      writer.WriteLine("global::System.Text.Json.JsonTokenType.String => reader.GetString(),");
      writer.WriteLine("global::System.Text.Json.JsonTokenType.True => \"true\",");
      writer.WriteLine("global::System.Text.Json.JsonTokenType.False => \"false\",");
      writer.WriteLine("global::System.Text.Json.JsonTokenType.Number => global::System.Text.Encoding.UTF8.GetString(reader.ValueSpan),");
      writer.WriteLine("_ => null");
      writer.CloseBodySemicolon();
      writer.WriteLine();
      writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray)");
      writer.OpenBody();
      writer.WriteLine("reader.Skip();");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("if (value is not null)");
      writer.OpenBody();

      if (hasPersonalDataFields)
      {
         writer.WriteLine("if (IsPersonalDataField(record.EventCode, key) || value.StartsWith(\"enc:v1:\", global::System.StringComparison.Ordinal))");
      }
      else
      {
         writer.WriteLine("if (value.StartsWith(\"enc:v1:\", global::System.StringComparison.Ordinal))");
      }

      writer.OpenBody();
      writer.WriteLine("value = protector is not null ? (protector.Unprotect(key, value) ?? \"[ERASED]\") : \"[PERSONAL_DATA]\";");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("values[key] = value;");
      writer.CloseBody();
      writer.CloseBody();
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine("catch (global::System.Text.Json.JsonException)");
      writer.OpenBody();
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("var result = new global::System.Text.StringBuilder(tpl.Length + 32);");
      writer.WriteLine("var index = 0;");
      writer.WriteLine();
      writer.WriteLine("while (index < tpl.Length)");
      writer.OpenBody();
      writer.WriteLine("if (tpl[index] == '{')");
      writer.OpenBody();
      writer.WriteLine("if (index + 1 < tpl.Length && tpl[index + 1] == '{')");
      writer.OpenBody();
      writer.WriteLine("result.Append('{');");
      writer.WriteLine("index += 2;");
      writer.WriteLine("continue;");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("var end = FindPlaceholderEnd(tpl, index + 1);");
      writer.WriteLine();
      writer.WriteLine("if (end > index + 1)");
      writer.OpenBody();
      writer.WriteLine("var placeholder = tpl.Substring(index + 1, end - index - 1);");
      writer.WriteLine();

      if (hasPropertyAliases)
      {
         writer.WriteLine("string? found = null;");
         writer.WriteLine("var resolved = false;");
         writer.WriteLine();
         writer.WriteLine("if (usedDescriptorFallback)");
         writer.OpenBody();
         writer.WriteLine("var alias = ResolvePropertyAlias(record.EventCode, placeholder);");
         writer.WriteLine();
         writer.WriteLine("if (alias is not null)");
         writer.OpenBody();
         writer.WriteLine("resolved = values.TryGetValue(alias, out found);");
         writer.CloseBody();
         writer.WriteLine();
         writer.WriteLine("if (!resolved)");
         writer.OpenBody();
         writer.WriteLine("resolved = values.TryGetValue(placeholder, out found);");
         writer.CloseBody();
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("resolved = values.TryGetValue(placeholder, out found);");
         writer.WriteLine();
         writer.WriteLine("if (!resolved)");
         writer.OpenBody();
         writer.WriteLine("var alias = ResolvePropertyAlias(record.EventCode, placeholder);");
         writer.WriteLine();
         writer.WriteLine("if (alias is not null)");
         writer.OpenBody();
         writer.WriteLine("resolved = values.TryGetValue(alias, out found);");
         writer.CloseBody();
         writer.CloseBody();
         writer.CloseBody();
         writer.WriteLine();
         writer.WriteLine("if (resolved)");
         writer.OpenBody();
         writer.WriteLine("result.Append(found);");
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("result.Append(tpl, index, end - index + 1);");
         writer.CloseBody();
      }
      else
      {
         writer.WriteLine("if (values.TryGetValue(placeholder, out var found))");
         writer.OpenBody();
         writer.WriteLine("result.Append(found);");
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("result.Append(tpl, index, end - index + 1);");
         writer.CloseBody();
      }

      writer.WriteLine();
      writer.WriteLine("index = end + 1;");
      writer.WriteLine("continue;");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine("else if (tpl[index] == '}' && index + 1 < tpl.Length && tpl[index + 1] == '}')");
      writer.OpenBody();
      writer.WriteLine("result.Append('}');");
      writer.WriteLine("index += 2;");
      writer.WriteLine("continue;");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("result.Append(tpl[index++]);");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("return result.ToString();");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteEntityExtractorFactory(
      ref CodeTextWriter writer,
      List<(string EntityType, List<(string EventCode, List<string> JsonFields)> Events)> entityMap)
   {
      writer.WriteLine("/// <summary>Creates zero-reflection entity ID extractors for every <c>[AuditEntity]</c> type declared in this assembly.</summary>");
      writer.WriteLine("public static global::System.Collections.Generic.IReadOnlyList<global::Beskar.Audit.Contracts.Interfaces.IAuditEntityIdExtractor> CreateEntityExtractors()");

      if (entityMap.Count == 0)
      {
         writer.UpIndent();
         writer.WriteLine("=> [];");
         writer.DownIndent();
         writer.WriteLine();
         return;
      }

      writer.OpenBody();
      writer.WriteLine("return");
      writer.WriteLine("[");
      writer.UpIndent();

      for (var i = 0; i < entityMap.Count; i++)
      {
         writer.WriteLineInterpolated($"new EntityExtractor_{i}(),");
      }

      writer.DownIndent();
      writer.WriteLine("];");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteResolvePropertyAlias(
      ref CodeTextWriter writer,
      List<(string EventCode, List<(string ClrName, string JsonName)> Aliases)> propertyAliases)
   {
      if (propertyAliases.Count == 0)
      {
         return;
      }

      writer.WriteLine("private static string? ResolvePropertyAlias(string eventCode, string placeholder)");
      writer.OpenBody();
      writer.WriteLine("switch (eventCode)");
      writer.OpenBody();

      for (var i = 0; i < propertyAliases.Count; i++)
      {
         var (eventCode, aliases) = propertyAliases[i];

         writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(eventCode)}:");
         writer.UpIndent();

         for (var j = 0; j < aliases.Count; j++)
         {
            var (clrName, jsonName) = aliases[j];
            writer.WriteLineInterpolated(
               $"if (string.Equals(placeholder, {AuditCodeFormattingHelper.FormatLiteral(clrName)}, global::System.StringComparison.OrdinalIgnoreCase)) return {AuditCodeFormattingHelper.FormatLiteral(jsonName)};");
         }

         writer.WriteLine("break;");
         writer.DownIndent();
      }

      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("return null;");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteIsPersonalDataField(
      ref CodeTextWriter writer,
      List<(string EventCode, List<string> JsonNames)> personalDataFields)
   {
      if (personalDataFields.Count == 0)
      {
         return;
      }

      writer.WriteLine("private static bool IsPersonalDataField(string eventCode, string jsonKey)");
      writer.OpenBody();
      writer.WriteLine("switch (eventCode)");
      writer.OpenBody();

      for (var i = 0; i < personalDataFields.Count; i++)
      {
         var (eventCode, fields) = personalDataFields[i];
         writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(eventCode)}:");
         writer.UpIndent();

         for (var j = 0; j < fields.Count; j++)
         {
            writer.WriteLineInterpolated(
               $"if (string.Equals(jsonKey, {AuditCodeFormattingHelper.FormatLiteral(fields[j])}, global::System.StringComparison.OrdinalIgnoreCase)) return true;");
         }

         writer.WriteLine("return false;");
         writer.DownIndent();
      }

      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("return false;");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteFindPlaceholderEnd(ref CodeTextWriter writer)
   {
      writer.WriteLine("private static int FindPlaceholderEnd(string template, int start)");
      writer.OpenBody();
      writer.WriteLine("if (start >= template.Length) return -1;");
      writer.WriteLine("var first = template[start];");
      writer.WriteLine("if (!(char.IsLetter(first) || first == '_')) return -1;");
      writer.WriteLine("for (var i = start + 1; i < template.Length; i++)");
      writer.OpenBody();
      writer.WriteLine("var ch = template[i];");
      writer.WriteLine("if (ch == '}') return i;");
      writer.WriteLine("if (!(char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.')) return -1;");
      writer.CloseBody();
      writer.WriteLine("return -1;");
      writer.CloseBody();
      writer.WriteLine();
   }

   private static void WriteNestedAdapters(
      ref CodeTextWriter writer,
      List<(string EntityType, List<(string EventCode, List<string> JsonFields)> Events)> entityMap)
   {
      writer.WriteLine("private static string? ResolveBestAcceptLanguage(string header, global::System.Collections.Generic.IReadOnlyList<string> available)");
      writer.OpenBody();
      writer.WriteLine("var entries = new global::System.Collections.Generic.List<(string Tag, double Q, int Order)>();");
      writer.WriteLine("var parts = header.Split(',');");
      writer.WriteLine();
      writer.WriteLine("for (var i = 0; i < parts.Length && entries.Count < 64; i++)");
      writer.OpenBody();
      writer.WriteLine("var segment = parts[i].Trim();");
      writer.WriteLine("if (segment.Length == 0) continue;");
      writer.WriteLine();
      writer.WriteLine("var semi = segment.IndexOf(';');");
      writer.WriteLine("var rawTag = semi >= 0 ? segment.Substring(0, semi) : segment;");
      writer.WriteLine("var q = 1.0;");
      writer.WriteLine();
      writer.WriteLine("if (semi >= 0)");
      writer.OpenBody();
      writer.WriteLine("var paramParts = segment.Substring(semi + 1).Split(';');");
      writer.WriteLine("for (var p = 0; p < paramParts.Length; p++)");
      writer.OpenBody();
      writer.WriteLine("var param = paramParts[p].Trim();");
      writer.WriteLine("if (param.Length == 0) continue;");
      writer.WriteLine("var eq = param.IndexOf('=');");
      writer.WriteLine("if (eq < 0)");
      writer.OpenBody();
      writer.WriteLine("if (string.Equals(param, \"q\", global::System.StringComparison.OrdinalIgnoreCase)) { q = -1.0; break; }");
      writer.WriteLine("continue;");
      writer.CloseBody();
      writer.WriteLine("var key = param.Substring(0, eq).Trim();");
      writer.WriteLine("if (!string.Equals(key, \"q\", global::System.StringComparison.OrdinalIgnoreCase)) continue;");
      writer.WriteLine("var rawVal = param.Substring(eq + 1).Trim();");
      writer.WriteLine("if (!double.TryParse(rawVal, global::System.Globalization.NumberStyles.AllowDecimalPoint, global::System.Globalization.CultureInfo.InvariantCulture, out var parsedQ) || !double.IsFinite(parsedQ) || parsedQ is < 0.0 or > 1.0) { q = -1.0; break; }");
      writer.WriteLine("q = parsedQ;");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("var normalized = rawTag.Trim().Replace('_', '-').ToLowerInvariant();");
      writer.WriteLine("if (normalized.Length > 0 && normalized != \"*\" && q > 0) entries.Add((normalized, q, i));");
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("entries.Sort(static (a, b) =>");
      writer.OpenBody();
      writer.WriteLine("var cmp = b.Q.CompareTo(a.Q);");
      writer.WriteLine("return cmp != 0 ? cmp : a.Order.CompareTo(b.Order);");
      writer.DownIndent();
      writer.WriteLine("});");
      writer.WriteLine();
      writer.WriteLine("for (var i = 0; i < entries.Count; i++)");
      writer.OpenBody();
      writer.WriteLine("var candidate = entries[i].Tag;");
      writer.WriteLine("while (candidate.Length > 0)");
      writer.OpenBody();
      writer.WriteLine("for (var j = 0; j < available.Count; j++)");
      writer.OpenBody();
      writer.WriteLine("if (string.Equals(available[j], candidate, global::System.StringComparison.Ordinal)) return available[j];");
      writer.CloseBody();
      writer.WriteLine("var dash = candidate.LastIndexOf('-');");
      writer.WriteLine("candidate = dash > 0 ? candidate.Substring(0, dash) : string.Empty;");
      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();
      writer.WriteLine("return null;");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("private sealed class CatalogAdapter : global::Beskar.Audit.Contracts.Interfaces.IAuditEventCatalog");
      writer.OpenBody();
      writer.WriteLine("public global::System.Collections.Generic.IReadOnlyList<global::Beskar.Audit.Contracts.Models.AuditEventDescriptor> Events => All;");
      writer.WriteLine("public global::System.Collections.Generic.IReadOnlyList<string> SupportedLanguages => AuditEventCatalog.SupportedLanguages;");
      writer.WriteLine("public string DefaultLanguage => AuditEventCatalog.DefaultLanguage;");
      writer.WriteLine("public bool TryGetDescriptor(string eventCode, out global::Beskar.Audit.Contracts.Models.AuditEventDescriptor? descriptor) => AuditEventCatalog.TryGetDescriptor(eventCode, out descriptor);");
      writer.WriteLine("public string? FormatRecord(global::Beskar.Audit.Contracts.Models.AuditRecord record, string? language = null, global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor? redactor = null, global::Beskar.Audit.Contracts.Interfaces.IAuditPersonalDataProtector? protector = null, global::Beskar.Audit.Contracts.Interfaces.IAuditUpcasterPipeline? upcasters = null) => AuditEventCatalog.FormatRecord(record, language, redactor, protector, upcasters);");
      writer.WriteLine("public global::Beskar.Audit.Contracts.Models.AuditTranslationCoverage GetTranslationCoverage(string language) => AuditEventCatalog.GetTranslationCoverage(language);");
      writer.CloseBody();
      writer.WriteLine();

      writer.WriteLine("private sealed class FallbackRedactor : global::Beskar.Audit.Contracts.Interfaces.IAuditRedactor");
      writer.OpenBody();
      writer.WriteLine("public static FallbackRedactor Instance { get; } = new();");
      writer.WriteLine("public string? Redact(string? value, global::Beskar.Audit.Contracts.Enums.AuditRedactionMode mode, string mask) => value is null ? null : mask;");
      writer.WriteLine("public string? Hash(string? value) => value is null ? null : \"[HASHED]\";");
      writer.CloseBody();

      for (var i = 0; i < entityMap.Count; i++)
      {
         var (entityType, eventEntries) = entityMap[i];

         writer.WriteLine();
         writer.WriteLineInterpolated($"private sealed class EntityExtractor_{i} : global::Beskar.Audit.Contracts.Interfaces.IAuditEntityIdExtractor");
         writer.OpenBody();

         for (var e = 0; e < eventEntries.Count; e++)
         {
            var jsonFields = eventEntries[e].JsonFields;
            var fieldLiterals = new string[jsonFields.Count];

            for (var f = 0; f < jsonFields.Count; f++)
            {
               fieldLiterals[f] = AuditCodeFormattingHelper.FormatLiteral(jsonFields[f]);
            }

            writer.WriteLineInterpolated($"private static readonly string[] Fields_{e} = [{string.Join(", ", fieldLiterals)}];");
         }

         writer.WriteLine();
         writer.WriteLineInterpolated($"public string EntityType => {AuditCodeFormattingHelper.FormatLiteral(entityType)};");
         writer.WriteLine();
         writer.WriteLine("public void CollectIds(global::Beskar.Audit.Contracts.Models.AuditRecord record, global::System.Collections.Generic.HashSet<string> destination)");
         writer.OpenBody();
         writer.WriteLine("switch (record.EventCode)");
         writer.OpenBody();

         for (var e = 0; e < eventEntries.Count; e++)
         {
            writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(eventEntries[e].EventCode)}:");
            writer.UpIndent();
            writer.WriteLineInterpolated($"CollectMatchingFields(record.PayloadUtf8.Span, destination, Fields_{e});");
            writer.WriteLine("break;");
            writer.DownIndent();
         }

         writer.CloseBody();
         writer.CloseBody();
         writer.WriteLine();

         writer.WriteLine("private static void CollectMatchingFields(global::System.ReadOnlySpan<byte> payloadUtf8, global::System.Collections.Generic.HashSet<string> destination, string[] fieldNames)");
         writer.OpenBody();
         writer.WriteLine("try");
         writer.OpenBody();
         writer.WriteLine("var reader = new global::System.Text.Json.Utf8JsonReader(payloadUtf8);");
         writer.WriteLine("if (!reader.Read() || reader.TokenType != global::System.Text.Json.JsonTokenType.StartObject) return;");
         writer.WriteLine();
         writer.WriteLine("while (reader.Read())");
         writer.OpenBody();
         writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.EndObject) break;");
         writer.WriteLine("if (reader.TokenType != global::System.Text.Json.JsonTokenType.PropertyName) continue;");
         writer.WriteLine("var prop = reader.GetString() ?? string.Empty;");
         writer.WriteLine("if (!reader.Read()) break;");
         writer.WriteLine();
         writer.WriteLine("var matched = false;");
         writer.WriteLine("for (var idx = 0; idx < fieldNames.Length; idx++)");
         writer.OpenBody();
         writer.WriteLine("if (string.Equals(prop, fieldNames[idx], global::System.StringComparison.OrdinalIgnoreCase))");
         writer.OpenBody();
         writer.WriteLine("matched = true;");
         writer.WriteLine("break;");
         writer.CloseBody();
         writer.CloseBody();
         writer.WriteLine();
         writer.WriteLine("if (!matched)");
         writer.OpenBody();
         writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
         writer.WriteLine("continue;");
         writer.CloseBody();
         writer.WriteLine();
         writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.String)");
         writer.OpenBody();
         writer.WriteLine("var id = reader.GetString();");
         writer.WriteLine("if (!string.IsNullOrWhiteSpace(id)) destination.Add(id);");
         writer.CloseBody();
         writer.WriteLine("else if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number)");
         writer.OpenBody();
         writer.WriteLine("destination.Add(global::System.Text.Encoding.UTF8.GetString(reader.ValueSpan));");
         writer.CloseBody();
         writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray)");
         writer.OpenBody();
         writer.WriteLine("reader.Skip();");
         writer.CloseBody();
         writer.CloseBody();
         writer.CloseBody();
         writer.WriteLine("catch (global::System.Text.Json.JsonException)");
         writer.OpenBody();
         writer.CloseBody();
         writer.CloseBody();
         writer.CloseBody();
      }
   }

   private static List<AuditEventSpec> DeduplicateAndSort(IReadOnlyList<AuditEventSpec> events)
   {
      var sorted = new List<AuditEventSpec>(events.Count);

      for (var i = 0; i < events.Count; i++)
      {
         sorted.Add(events[i]);
      }

      sorted.Sort(static (left, right) => string.CompareOrdinal(left.Code, right.Code));

      var distinct = new List<AuditEventSpec>(sorted.Count);
      var seen = new HashSet<string>(StringComparer.Ordinal);

      for (var i = 0; i < sorted.Count; i++)
      {
         if (seen.Add(sorted[i].Code))
         {
            distinct.Add(sorted[i]);
         }
      }

      return distinct;
   }

   private static List<(string EntityType, List<(string EventCode, List<string> JsonFields)> Events)> CollectEntityExtractors(
      List<AuditEventSpec> distinct)
   {
      var byEntityType = new Dictionary<string, List<(string EventCode, List<string> JsonFields)>>(StringComparer.Ordinal);

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var perType = new Dictionary<string, List<string>>(StringComparer.Ordinal);
         var props = ev.Properties.Array;

         for (var j = 0; j < props.Length; j++)
         {
            var p = props[j];

            if (p.IsIgnored || p.IsRedacted || p.IsHashed || p.IsPersonalData || string.IsNullOrWhiteSpace(p.EntityType))
            {
               continue;
            }

            if (!perType.TryGetValue(p.EntityType!, out var fieldList))
            {
               fieldList = [];
               perType[p.EntityType!] = fieldList;
            }

            fieldList.Add(p.JsonName);
         }

         foreach (var kv in perType)
         {
            if (!byEntityType.TryGetValue(kv.Key, out var eventList))
            {
               eventList = [];
               byEntityType[kv.Key] = eventList;
            }

            eventList.Add((ev.Code, kv.Value));
         }
      }

      var result = new List<(string EntityType, List<(string EventCode, List<string> JsonFields)> Events)>(byEntityType.Count);

      foreach (var kv in byEntityType)
      {
         result.Add((kv.Key, kv.Value));
      }

      result.Sort(static (left, right) => string.CompareOrdinal(left.EntityType, right.EntityType));

      return result;
   }

   private static List<(string EventCode, List<(string ClrName, string JsonName)> Aliases)> CollectPropertyAliases(
      List<AuditEventSpec> distinct)
   {
      var result = new List<(string EventCode, List<(string ClrName, string JsonName)> Aliases)>();

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var props = ev.Properties.Array;
         List<(string ClrName, string JsonName)>? aliases = null;
         var seenClr = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

         for (var j = 0; j < props.Length; j++)
         {
            var p = props[j];

            if (p.IsIgnored || string.Equals(p.JsonName, p.Name, StringComparison.OrdinalIgnoreCase))
            {
               continue;
            }

            if (!seenClr.Add(p.Name))
            {
               continue;
            }

            aliases ??= [];
            aliases.Add((p.Name, p.JsonName));
         }

         if (aliases is not null)
         {
            result.Add((ev.Code, aliases));
         }
      }

      return result;
   }

   private static List<(string EventCode, List<string> JsonNames)> CollectPersonalDataFields(
      List<AuditEventSpec> distinct)
   {
      var result = new List<(string EventCode, List<string> JsonNames)>();

      for (var i = 0; i < distinct.Count; i++)
      {
         var ev = distinct[i];
         var props = ev.Properties.Array;
         List<string>? names = null;
         var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

         for (var j = 0; j < props.Length; j++)
         {
            var p = props[j];

            if (p.IsIgnored || !p.IsPersonalData)
            {
               continue;
            }

            names ??= [];

            if (seen.Add(p.JsonName))
            {
               names.Add(p.JsonName);
            }

            if (seen.Add(p.Name))
            {
               names.Add(p.Name);
            }
         }

         if (names is not null)
         {
            result.Add((ev.Code, names));
         }
      }

      return result;
   }
}
