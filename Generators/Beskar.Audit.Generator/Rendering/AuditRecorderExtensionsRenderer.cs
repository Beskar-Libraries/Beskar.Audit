using System.Globalization;
using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Models;
using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator.Rendering;

internal sealed class AuditRecorderExtensionsRenderer(SourceProductionContext context) : CodeRenderer(context)
{
   public required IReadOnlyList<AuditEventSpec> Events { get; init; }

   public required string GeneratorName { get; init; }

   public required string GeneratorVersion { get; init; }

   protected override string Render()
   {
      var positionalEvents = FilterAndSortPositionalEvents(Events);

      if (positionalEvents.Count == 0)
      {
         return string.Empty;
      }

      var scopeGroups = GroupByScope(positionalEvents);
      var facadeNames = AssignFacadeNames(scopeGroups);

      var writer = new CodeTextWriter(stackalloc char[2048], stackalloc char[128]);

      try
      {
         AuditCodeFormattingHelper.WriteGeneratorHeader(ref writer, GeneratorName, GeneratorVersion);

         writer.WriteNamespace("Beskar.Audit.Generated");

         writer.WriteLine("/// <summary>Zero-allocation source-generated fluent recording helpers and domain-scoped facades.</summary>");
         writer.WriteLine("internal static class AuditRecorderExtensions");
         writer.OpenBody();

         writer.WriteLine("extension(global::Beskar.Audit.Contracts.Interfaces.IAuditRecorder recorder)");
         writer.OpenBody();

         WriteEventRecordMethods(ref writer, positionalEvents);
         WriteScopeFacadeFactories(ref writer, scopeGroups, facadeNames);

         writer.CloseBody();
         writer.CloseBody();

         WriteScopeFacadeStructs(ref writer, scopeGroups, facadeNames);

         return writer.WrittenSpan.ToString();
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void WriteEventRecordMethods(ref CodeTextWriter writer, List<AuditEventSpec> positionalEvents)
   {
      var usedNames = new HashSet<string>(StringComparer.Ordinal);

      for (var i = 0; i < positionalEvents.Count; i++)
      {
         var ev = positionalEvents[i];
         var baseName = AuditCodeFormattingHelper.StripSuffix(ev.Header.SelfTypeName, "Event");
         var methodName = $"Record{baseName}Async";

         if (!usedNames.Add(methodName))
         {
            continue;
         }

         var paramDecls = new List<string>();
         var ctorArgs = new List<string>();
         var usedParams = new HashSet<string>(StringComparer.Ordinal) { "recorder", "__ev" };
         var ctorParams = ev.ConstructorParameters.Array;

         for (var j = 0; j < ctorParams.Length; j++)
         {
            var cp = ctorParams[j];
            var pName = AuditCodeFormattingHelper.SafeParameterName(
               AuditCodeFormattingHelper.ToCamelCase(cp.Name),
               usedParams);

            var defaultSuffix = cp.HasDefaultValue ? $" = {cp.DefaultLiteral}" : string.Empty;

            paramDecls.Add($"{cp.TypeFqn} {pName}{defaultSuffix}");
            ctorArgs.Add(pName);
         }

         var extraName = AuditCodeFormattingHelper.SafeParameterName("extraFields", usedParams);
         var sevName = AuditCodeFormattingHelper.SafeParameterName("severityOverride", usedParams);
         var ctName = AuditCodeFormattingHelper.SafeParameterName("ct", usedParams);

         paramDecls.Add($"global::Beskar.Audit.Contracts.Primitives.AuditExtraFieldsAction? {extraName} = null");
         paramDecls.Add($"global::Beskar.Audit.Contracts.Enums.AuditSeverity? {sevName} = null");
         paramDecls.Add($"global::System.Threading.CancellationToken {ctName} = default");

         writer.WriteLineInterpolated($"public global::System.Threading.Tasks.ValueTask<global::Beskar.Audit.Contracts.Models.AuditRecord> {methodName}(");
         writer.UpIndent();

         for (var p = 0; p < paramDecls.Count; p++)
         {
            var comma = p + 1 < paramDecls.Count ? "," : ")";
            writer.WriteLineInterpolated($"{paramDecls[p]}{comma}");
         }

         writer.DownIndent();
         writer.OpenBody();
         writer.WriteLineInterpolated($"var __ev = new {ev.FullTypeName}({string.Join(", ", ctorArgs)});");
         writer.WriteLineInterpolated($"return recorder.RecordAsync(in __ev, {extraName}, {sevName}, {ctName});");
         writer.CloseBody();
         writer.WriteLine();
      }
   }

   private static void WriteScopeFacadeFactories(
      ref CodeTextWriter writer,
      List<AuditScopeGroup> scopeGroups,
      Dictionary<(string ScopePascal, string ScopeClrFqn), string> facadeNames)
   {
      for (var i = 0; i < scopeGroups.Count; i++)
      {
         var group = scopeGroups[i];
         var structName = facadeNames[(group.ScopeTypePascal, group.ScopeClrTypeFqn)];
         var xmlScope = AuditCodeFormattingHelper.EscapeXmlCommentText(group.ScopeTypeRaw);

         writer.WriteLineInterpolated($"/// <summary>Creates a zero-allocation audit facade bound to <c>{xmlScope}</c> scope <paramref name=\"scopeId\"/>.</summary>");
         writer.WriteLineInterpolated($"public {structName} For{group.ScopeTypePascal}({group.ScopeTypeFqn} scopeId)");
         writer.UpIndent();
         writer.WriteLineInterpolated($"=> new {structName}(recorder, scopeId);");
         writer.DownIndent();

         if (i + 1 < scopeGroups.Count)
         {
            writer.WriteLine();
         }
      }
   }

   private static void WriteScopeFacadeStructs(
      ref CodeTextWriter writer,
      List<AuditScopeGroup> scopeGroups,
      Dictionary<(string ScopePascal, string ScopeClrFqn), string> facadeNames)
   {
      for (var i = 0; i < scopeGroups.Count; i++)
      {
         var group = scopeGroups[i];
         var structName = facadeNames[(group.ScopeTypePascal, group.ScopeClrTypeFqn)];
         var scopeLiteral = AuditCodeFormattingHelper.FormatLiteral(group.ScopeTypeRaw);
         var xmlScope = AuditCodeFormattingHelper.EscapeXmlCommentText(group.ScopeTypeRaw);

         writer.WriteLine();
         writer.WriteLineInterpolated($"/// <summary>Zero-allocation domain audit facade bound to a specific <c>{xmlScope}</c> scope.</summary>");
         writer.WriteLineInterpolated($"internal readonly struct {structName}");
         writer.OpenBody();

         writer.WriteLine("private readonly global::Beskar.Audit.Contracts.Interfaces.IAuditRecorder _recorder;");
         writer.WriteLine();
         writer.WriteLineInterpolated($"public {group.ScopeTypeFqn} ScopeId {{ get; }}");
         writer.WriteLine();
         writer.WriteLineInterpolated($"public string ScopeType => {scopeLiteral};");
         writer.WriteLine();

         writer.WriteLineInterpolated($"public {structName}(global::Beskar.Audit.Contracts.Interfaces.IAuditRecorder recorder, {group.ScopeTypeFqn} scopeId)");
         writer.OpenBody();
         writer.WriteLine("global::System.ArgumentNullException.ThrowIfNull(recorder);");
         writer.WriteLine();
         writer.WriteLine("_recorder = recorder;");
         writer.WriteLine("ScopeId = scopeId;");
         writer.CloseBody();
         writer.WriteLine();

         WriteFacadeEventMethods(ref writer, group);

         writer.WriteLine("public global::System.Threading.Tasks.ValueTask<global::Beskar.Audit.Contracts.Models.AuditRecord?> RecordDiffAsync<TDiff>(");
         writer.UpIndent();
         writer.WriteLine("string? actorId,");
         writer.WriteLine("string? targetId,");
         writer.WriteLine("in TDiff before,");
         writer.WriteLine("in TDiff after,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Primitives.AuditExtraFieldsAction? extraFields = null,");
         writer.WriteLine("string? message = null,");
         writer.WriteLine("bool recordWhenUnchanged = false,");
         writer.WriteLine("string? subjectId = null,");
         writer.WriteLine("global::System.Threading.CancellationToken ct = default)");
         writer.WriteLine("where TDiff : global::Beskar.Audit.Contracts.Interfaces.IAuditDiffable<TDiff>");
         writer.WriteLineInterpolated($"=> _recorder.RecordDiffAsync({scopeLiteral}, global::System.Convert.ToString((object?)ScopeId, global::System.Globalization.CultureInfo.InvariantCulture), actorId, targetId, in before, in after, extraFields, message, recordWhenUnchanged, subjectId, ct);");
         writer.DownIndent();
         writer.WriteLine();

         writer.WriteLine("public global::System.Threading.Tasks.ValueTask<global::Beskar.Audit.Contracts.Models.AuditRecord> RecordRawAsync(");
         writer.UpIndent();
         writer.WriteLine("string eventCode,");
         writer.WriteLine("string? actorId = null,");
         writer.WriteLine("string? targetId = null,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Primitives.AuditExtraFieldsAction? fields = null,");
         writer.WriteLine("string? message = null,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Enums.AuditSeverity severity = global::Beskar.Audit.Contracts.Enums.AuditSeverity.Info,");
         writer.WriteLine("string? category = null,");
         writer.WriteLine("global::System.Threading.CancellationToken ct = default)");
         writer.WriteLineInterpolated($"=> _recorder.RecordRawAsync(eventCode, {scopeLiteral}, global::System.Convert.ToString((object?)ScopeId, global::System.Globalization.CultureInfo.InvariantCulture), actorId, targetId, fields, message, severity, category, ct);");
         writer.DownIndent();
         writer.WriteLine();

         writer.WriteLine("public global::Beskar.Audit.Contracts.Interfaces.IAuditOperationScope BeginOperation(");
         writer.UpIndent();
         writer.WriteLine("string operationName,");
         writer.WriteLine("string? actorId = null,");
         writer.WriteLine("string? targetId = null,");
         writer.WriteLine("string? category = null,");
         writer.WriteLine("global::Beskar.Audit.Contracts.Enums.AuditSeverity severity = global::Beskar.Audit.Contracts.Enums.AuditSeverity.Info)");
         writer.WriteLineInterpolated($"=> _recorder.BeginOperation(operationName, {scopeLiteral}, global::System.Convert.ToString((object?)ScopeId, global::System.Globalization.CultureInfo.InvariantCulture), actorId, targetId, category, severity);");
         writer.DownIndent();

         writer.CloseBody();
      }
   }

   private static void WriteFacadeEventMethods(ref CodeTextWriter writer, AuditScopeGroup group)
   {
      var usedMethods = new HashSet<string>(StringComparer.Ordinal)
      {
         "RecordDiffAsync",
         "RecordRawAsync",
         "BeginOperation",
         "Equals",
         "GetHashCode",
         "ToString",
         "GetType"
      };

      for (var i = 0; i < group.Events.Count; i++)
      {
         var ev = group.Events[i];
         var trimmed = AuditCodeFormattingHelper.StripSuffix(ev.Header.SelfTypeName, "Event");

         if (trimmed.StartsWith(group.ScopeTypePascal, StringComparison.Ordinal)
            && trimmed.Length > group.ScopeTypePascal.Length
            && (char.IsLetter(trimmed[group.ScopeTypePascal.Length]) || trimmed[group.ScopeTypePascal.Length] == '_'))
         {
            trimmed = trimmed.Substring(group.ScopeTypePascal.Length);
         }

         var methodName = $"{trimmed}Async";

         if (!usedMethods.Add(methodName))
         {
            methodName = $"{AuditCodeFormattingHelper.StripSuffix(ev.Header.SelfTypeName, "Event")}Async";

            if (!usedMethods.Add(methodName))
            {
               continue;
            }
         }

         var paramDecls = new List<string>();
         var ctorArgs = new List<string>();
         var usedParams = new HashSet<string>(StringComparer.Ordinal) { "__ev", "_recorder", "ScopeId", "ScopeType" };
         var ctorParams = ev.ConstructorParameters.Array;

         for (var j = 0; j < ctorParams.Length; j++)
         {
            var cp = ctorParams[j];

            if (cp.IsScopeParameter)
            {
               ctorArgs.Add("this.ScopeId");
               continue;
            }

            var pName = AuditCodeFormattingHelper.SafeParameterName(
               AuditCodeFormattingHelper.ToCamelCase(cp.Name),
               usedParams);

            var defaultSuffix = cp.HasDefaultValue ? $" = {cp.DefaultLiteral}" : string.Empty;

            paramDecls.Add($"{cp.TypeFqn} {pName}{defaultSuffix}");
            ctorArgs.Add(pName);
         }

         var extraName = AuditCodeFormattingHelper.SafeParameterName("extraFields", usedParams);
         var sevName = AuditCodeFormattingHelper.SafeParameterName("severityOverride", usedParams);
         var ctName = AuditCodeFormattingHelper.SafeParameterName("ct", usedParams);

         paramDecls.Add($"global::Beskar.Audit.Contracts.Primitives.AuditExtraFieldsAction? {extraName} = null");
         paramDecls.Add($"global::Beskar.Audit.Contracts.Enums.AuditSeverity? {sevName} = null");
         paramDecls.Add($"global::System.Threading.CancellationToken {ctName} = default");

         writer.WriteLineInterpolated($"public global::System.Threading.Tasks.ValueTask<global::Beskar.Audit.Contracts.Models.AuditRecord> {methodName}(");
         writer.UpIndent();

         for (var p = 0; p < paramDecls.Count; p++)
         {
            var comma = p + 1 < paramDecls.Count ? "," : ")";
            writer.WriteLineInterpolated($"{paramDecls[p]}{comma}");
         }

         writer.DownIndent();
         writer.OpenBody();
         writer.WriteLineInterpolated($"var __ev = new {ev.FullTypeName}({string.Join(", ", ctorArgs)});");
         writer.WriteLineInterpolated($"return this._recorder.RecordAsync(in __ev, {extraName}, {sevName}, {ctName});");
         writer.CloseBody();
         writer.WriteLine();
      }
   }

   private static List<AuditEventSpec> FilterAndSortPositionalEvents(IReadOnlyList<AuditEventSpec> events)
   {
      var list = new List<AuditEventSpec>();

      for (var i = 0; i < events.Count; i++)
      {
         var ev = events[i];

         if (ev.HasPositionalConstructor
            && ev.ConstructorParameters.Length > 0
            && ev.IsPubliclyAccessible
            && !ev.HasUnsatisfiedRequiredMembers)
         {
            list.Add(ev);
         }
      }

      list.Sort(static (left, right) => string.CompareOrdinal(left.Code, right.Code));

      return list;
   }

   private static List<AuditScopeGroup> GroupByScope(List<AuditEventSpec> positionalEvents)
   {
      var groups = new List<AuditScopeGroup>();

      for (var i = 0; i < positionalEvents.Count; i++)
      {
         var ev = positionalEvents[i];
         var ctorParams = ev.ConstructorParameters.Array;
         AuditConstructorParameterSpec? scopeParam = null;

         for (var j = 0; j < ctorParams.Length; j++)
         {
            if (ctorParams[j].IsScopeParameter)
            {
               scopeParam = ctorParams[j];
               break;
            }
         }

         if (scopeParam is null)
         {
            continue;
         }

         var props = ev.Properties.Array;
         string? explicitScopeType = null;
         var scopeProtected = false;

         for (var j = 0; j < props.Length; j++)
         {
            if (props[j].IsScope)
            {
               explicitScopeType = props[j].ExplicitScopeType;
               scopeProtected = props[j].IsIgnored || props[j].IsRedacted || props[j].IsHashed || props[j].IsPersonalData;
               break;
            }
         }

         if (scopeProtected)
         {
            continue;
         }

         var scopeRaw = explicitScopeType ?? ev.DefaultScopeType ?? ev.Category;
         var scopePascal = AuditCodeFormattingHelper.ToSafePascalIdentifier(scopeRaw);

         if (string.IsNullOrEmpty(scopePascal))
         {
            continue;
         }

         AuditScopeGroup? match = null;

         for (var g = 0; g < groups.Count; g++)
         {
            if (string.Equals(groups[g].ScopeTypePascal, scopePascal, StringComparison.Ordinal)
               && string.Equals(groups[g].ScopeClrTypeFqn, scopeParam.Value.ClrTypeFqn, StringComparison.Ordinal))
            {
               match = groups[g];
               break;
            }
         }

         if (match is not null)
         {
            if (match.ScopeTypeFqn.EndsWith("?", StringComparison.Ordinal)
               && !scopeParam.Value.TypeFqn.EndsWith("?", StringComparison.Ordinal))
            {
               match.ScopeTypeFqn = scopeParam.Value.TypeFqn;
            }

            match.Events.Add(ev);
         }
         else
         {
            groups.Add(new AuditScopeGroup(
               scopeRaw,
               scopePascal,
               scopeParam.Value.TypeFqn,
               scopeParam.Value.ClrTypeFqn,
               scopeParam.Value.SimpleTypeName,
               [ev]));
         }
      }

      return groups;
   }

   private static Dictionary<(string ScopePascal, string ScopeClrFqn), string> AssignFacadeNames(List<AuditScopeGroup> groups)
   {
      var names = new Dictionary<(string ScopePascal, string ScopeClrFqn), string>();
      var usedStructNames = new HashSet<string>(StringComparer.Ordinal);

      for (var i = 0; i < groups.Count; i++)
      {
         var group = groups[i];
         var sameScopeCount = 0;

         for (var j = 0; j < groups.Count; j++)
         {
            if (string.Equals(groups[j].ScopeTypePascal, group.ScopeTypePascal, StringComparison.Ordinal))
            {
               sameScopeCount++;
            }
         }

         var shortPart = AuditCodeFormattingHelper.ToSafePascalIdentifier(group.ScopeTypeShortName);

         if (string.IsNullOrEmpty(shortPart))
         {
            shortPart = "Scope";
         }

         var baseName = sameScopeCount == 1
            ? $"{group.ScopeTypePascal}AuditScope"
            : $"{group.ScopeTypePascal}AuditScope_{shortPart}";

         var structName = baseName;
         var suffix = 2;

         while (!usedStructNames.Add(structName))
         {
            structName = $"{baseName}_{suffix.ToString(CultureInfo.InvariantCulture)}";
            suffix++;
         }

         names[(group.ScopeTypePascal, group.ScopeClrTypeFqn)] = structName;
      }

      return names;
   }
}
