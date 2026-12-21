using System.Globalization;
using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Helpers.Memory;
using Beskar.Audit.Generator.Models;

namespace Beskar.Audit.Generator.Rendering;

internal static class AuditJsonEmissionHelper
{
   private const byte RedactModeRemove = 4;

   public static string GetEqualityExpression(
      string left,
      string right,
      string typeFqn,
      AuditTypeKindSpec kind)
   {
      return kind.Kind switch
      {
         AuditPropertyTypeKind.Array or AuditPropertyTypeKind.List or AuditPropertyTypeKind.HashSet
            => $"__SeqEqual({left}, {right})",
         AuditPropertyTypeKind.StringDictionary
            => $"__DictEqual({left}, {right})",
         _ => $"global::System.Collections.Generic.EqualityComparer<{typeFqn}>.Default.Equals({left}, {right})"
      };
   }

   public static void WriteDiffEqualityHelpers(
      ref CodeTextWriter writer,
      bool needsSequenceEquality,
      bool needsDictionaryEquality)
   {
      if (needsSequenceEquality)
      {
         writer.WriteLine();
         writer.WriteLine("private static bool __SeqEqual<T>(global::System.Collections.Generic.IEnumerable<T>? a, global::System.Collections.Generic.IEnumerable<T>? b)");
         writer.OpenBody();

         writer.WriteLine("if (ReferenceEquals(a, b)) return true;");
         writer.WriteLine("if (a is null || b is null) return false;");
         writer.WriteLine("if (a is global::System.Collections.Generic.ISet<T> sa && b is global::System.Collections.Generic.ISet<T> sb) return sa.SetEquals(sb);");
         writer.WriteLine("return global::System.Linq.Enumerable.SequenceEqual(a, b);");

         writer.CloseBody();
      }

      if (needsDictionaryEquality)
      {
         writer.WriteLine();
         writer.WriteLine("private static bool __DictEqual<T>(global::System.Collections.Generic.IEnumerable<global::System.Collections.Generic.KeyValuePair<string, T>>? a, global::System.Collections.Generic.IEnumerable<global::System.Collections.Generic.KeyValuePair<string, T>>? b)");
         writer.OpenBody();

         writer.WriteLine("if (ReferenceEquals(a, b)) return true;");
         writer.WriteLine("if (a is null || b is null) return false;");
         writer.WriteLine();

         writer.WriteLine("if (a is global::System.Collections.Generic.IReadOnlyDictionary<string, T> ra && b is global::System.Collections.Generic.IReadOnlyDictionary<string, T> rb)");
         writer.OpenBody();
         writer.WriteLine("if (ra.Count != rb.Count) return false;");
         writer.WriteLine("foreach (var kv in ra)");
         writer.OpenBody();
         writer.WriteLine("if (!rb.TryGetValue(kv.Key, out var bv) || !global::System.Collections.Generic.EqualityComparer<T>.Default.Equals(kv.Value, bv)) return false;");
         writer.CloseBody();
         writer.WriteLine("return true;");
         writer.CloseBody();
         writer.WriteLine();

         writer.WriteLine("if (a is global::System.Collections.Generic.IDictionary<string, T> da && b is global::System.Collections.Generic.IDictionary<string, T> db)");
         writer.OpenBody();
         writer.WriteLine("if (da.Count != db.Count) return false;");
         writer.WriteLine("foreach (var kv in da)");
         writer.OpenBody();
         writer.WriteLine("if (!db.TryGetValue(kv.Key, out var bv) || !global::System.Collections.Generic.EqualityComparer<T>.Default.Equals(kv.Value, bv)) return false;");
         writer.CloseBody();
         writer.WriteLine("return true;");
         writer.CloseBody();
         writer.WriteLine();

         writer.WriteLine("return global::System.Linq.Enumerable.SequenceEqual(a, b);");

         writer.CloseBody();
      }
   }

   public static void WriteJsonProperty(
      ref CodeTextWriter writer,
      string jsonPropertyName,
      string valueExpr,
      AuditPropertySpec property,
      string subjectIdVar,
      ref int varCounter)
   {
      WriteJsonProperty(
         ref writer,
         jsonPropertyName,
         valueExpr,
         property,
         AuditProtectionContext.None,
         subjectIdVar,
         ref varCounter);
   }

   public static void WriteJsonProperty(
      ref CodeTextWriter writer,
      string jsonPropertyName,
      string valueExpr,
      AuditPropertySpec property,
      AuditProtectionContext inheritedProtection,
      string subjectIdVar,
      ref int varCounter)
   {
      var propLiteral = AuditCodeFormattingHelper.FormatLiteral(jsonPropertyName);
      var effectiveProtection = property.IsPersonalData || property.IsRedacted || property.IsHashed
         ? AuditProtectionContext.FromProperty(property)
         : inheritedProtection.HasProtection
            ? inheritedProtection with { AadName = property.JsonName }
            : AuditProtectionContext.None;

      if (effectiveProtection.IsRedacted && effectiveProtection.RedactMode == RedactModeRemove)
      {
         return;
      }

      WriteTypedProperty(ref writer, propLiteral, valueExpr, property.TypeKind, effectiveProtection, subjectIdVar, ref varCounter);
   }

   public static void WriteObjectReaderBody(
      ref CodeTextWriter writer,
      string typeFqn,
      bool hasPositionalCtor,
      SequenceArray<string> ctorParamNames,
      SequenceArray<AuditPropertySpec> properties,
      string resultVar,
      ref int readCounter)
   {
      WriteObjectReaderBody(
         ref writer,
         typeFqn,
         hasPositionalCtor,
         ctorParamNames,
         properties,
         AuditProtectionContext.None,
         resultVar,
         ref readCounter);
   }

   public static void WriteObjectReaderBody(
      ref CodeTextWriter writer,
      string typeFqn,
      bool hasPositionalCtor,
      SequenceArray<string> ctorParamNames,
      SequenceArray<AuditPropertySpec> properties,
      AuditProtectionContext inheritedProtection,
      string resultVar,
      ref int readCounter)
   {
      var prefix = $"_p{(readCounter++).ToString(CultureInfo.InvariantCulture)}_";
      var props = properties.Array;

      for (var i = 0; i < props.Length; i++)
      {
         writer.WriteLineInterpolated($"{props[i].TypeFqn} {prefix}{props[i].Name} = default!;");
      }

      writer.WriteLine();

      var propNameVar = $"__prop{(readCounter++).ToString(CultureInfo.InvariantCulture)}";

      writer.WriteLine("while (reader.Read())");
      writer.OpenBody();

      writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.EndObject) break;");
      writer.WriteLine("if (reader.TokenType != global::System.Text.Json.JsonTokenType.PropertyName) continue;");
      writer.WriteLine();
      writer.WriteLineInterpolated($"var {propNameVar} = reader.GetString() ?? string.Empty;");
      writer.WriteLine("if (!reader.Read()) break;");
      writer.WriteLine();

      var primaryJsonNames = new HashSet<string>(StringComparer.Ordinal);

      for (var i = 0; i < props.Length; i++)
      {
         if (!props[i].IsIgnored)
         {
            primaryJsonNames.Add(props[i].JsonName.ToLowerInvariant());
         }
      }

      var emittedCases = new HashSet<string>(StringComparer.Ordinal);

      writer.WriteLineInterpolated($"switch ({propNameVar}.ToLowerInvariant())");
      writer.OpenBody();

      for (var i = 0; i < props.Length; i++)
      {
         var property = props[i];

         if (property.IsIgnored)
         {
            continue;
         }

         var jsonLower = property.JsonName.ToLowerInvariant();
         var clrLower = property.Name.ToLowerInvariant();
         var emitPrimary = emittedCases.Add(jsonLower);
         var emitClrFallback = !string.Equals(jsonLower, clrLower, StringComparison.Ordinal)
            && !primaryJsonNames.Contains(clrLower)
            && emittedCases.Add(clrLower);

         if (!emitPrimary && !emitClrFallback)
         {
            continue;
         }

         if (emitPrimary)
         {
            writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(jsonLower)}:");
         }

         if (emitClrFallback)
         {
            writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(clrLower)}:");
         }

         var effectiveProtection = property.IsPersonalData || property.IsRedacted || property.IsHashed
            ? AuditProtectionContext.FromProperty(property)
            : inheritedProtection.HasProtection
               ? inheritedProtection with { AadName = property.JsonName }
               : AuditProtectionContext.None;

         writer.UpIndent();
         WriteJsonPropertyRead(ref writer, $"{prefix}{property.Name}", property.TypeKind, effectiveProtection, ref readCounter);
         writer.WriteLine("break;");
         writer.DownIndent();
      }

      writer.WriteLine("default:");
      writer.UpIndent();
      writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
      writer.WriteLine("break;");
      writer.DownIndent();

      writer.CloseBody();
      writer.CloseBody();
      writer.WriteLine();

      var ctorNames = ctorParamNames.Array;

      if (hasPositionalCtor && ctorNames.Length > 0)
      {
         var args = new string[ctorNames.Length];
         var ctorPropNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

         for (var i = 0; i < ctorNames.Length; i++)
         {
            if (string.IsNullOrEmpty(ctorNames[i]))
            {
               args[i] = "default!";
               continue;
            }

            ctorPropNames.Add(ctorNames[i]);
            var matched = FindPropertyIgnoreCase(props, ctorNames[i]);
            args[i] = matched is not null ? $"{prefix}{matched.Name}" : "default!";
         }

         var extraSettable = new List<string>();

         for (var i = 0; i < props.Length; i++)
         {
            if (props[i].HasSetter && !ctorPropNames.Contains(props[i].Name))
            {
               extraSettable.Add($"{AuditCodeFormattingHelper.EscapeIdentifier(props[i].Name)} = {prefix}{props[i].Name}");
            }
         }

         if (extraSettable.Count > 0)
         {
            writer.WriteLineInterpolated($"{resultVar} = new {typeFqn}({string.Join(", ", args)}) {{ {string.Join(", ", extraSettable)} }};");
         }
         else
         {
            writer.WriteLineInterpolated($"{resultVar} = new {typeFqn}({string.Join(", ", args)});");
         }
      }
      else
      {
         var settable = new List<string>();

         for (var i = 0; i < props.Length; i++)
         {
            if (props[i].HasSetter)
            {
               settable.Add($"{AuditCodeFormattingHelper.EscapeIdentifier(props[i].Name)} = {prefix}{props[i].Name}");
            }
         }

         writer.WriteLineInterpolated($"{resultVar} = new {typeFqn} {{ {string.Join(", ", settable)} }};");
      }
   }

   private static bool IsStructuredKind(AuditPropertyTypeKind kind)
      => kind is AuditPropertyTypeKind.Array
         or AuditPropertyTypeKind.List
         or AuditPropertyTypeKind.HashSet
         or AuditPropertyTypeKind.StringDictionary
         or AuditPropertyTypeKind.NestedObject;

   private static void WriteProtectedScalarProperty(
      ref CodeTextWriter writer,
      string propLiteral,
      string valueExpr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar)
   {
      if (protection.IsPersonalData)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToPersonalDataString(valueExpr, kind);
         var aadNameLiteral = AuditCodeFormattingHelper.FormatLiteral(protection.AadName);

         writer.WriteLineInterpolated(
            $"writer.WriteString({propLiteral}, protector is not null ? protector.Protect({subjectIdVar}, {aadNameLiteral}, {strExpr}) : redactor.Redact({strExpr}, global::Beskar.Audit.Contracts.Enums.AuditRedactionMode.Full, \"***\"));");
         return;
      }

      if (protection.IsRedacted)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, kind);
         var maskLiteral = AuditCodeFormattingHelper.FormatLiteral(protection.RedactMask);

         writer.WriteLineInterpolated(
            $"writer.WriteString({propLiteral}, redactor.Redact({strExpr}, (global::Beskar.Audit.Contracts.Enums.AuditRedactionMode){protection.RedactMode}, {maskLiteral}));");
         return;
      }

      if (protection.IsHashed)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, kind);
         writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, redactor.Hash({strExpr}));");
      }
   }

   private static void WriteProtectedScalarValue(
      ref CodeTextWriter writer,
      string valueExpr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar)
   {
      if (protection.IsPersonalData)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToPersonalDataString(valueExpr, kind);
         var aadNameLiteral = AuditCodeFormattingHelper.FormatLiteral(protection.AadName);

         writer.WriteLineInterpolated(
            $"writer.WriteStringValue(protector is not null ? protector.Protect({subjectIdVar}, {aadNameLiteral}, {strExpr}) : redactor.Redact({strExpr}, global::Beskar.Audit.Contracts.Enums.AuditRedactionMode.Full, \"***\"));");
         return;
      }

      if (protection.IsRedacted)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, kind);
         var maskLiteral = AuditCodeFormattingHelper.FormatLiteral(protection.RedactMask);

         writer.WriteLineInterpolated(
            $"writer.WriteStringValue(redactor.Redact({strExpr}, (global::Beskar.Audit.Contracts.Enums.AuditRedactionMode){protection.RedactMode}, {maskLiteral}));");
         return;
      }

      if (protection.IsHashed)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, kind);
         writer.WriteLineInterpolated($"writer.WriteStringValue(redactor.Hash({strExpr}));");
      }
   }

   private static void WriteTypedProperty(
      ref CodeTextWriter writer,
      string propLiteral,
      string valueExpr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar,
      ref int varCounter)
   {
      if (protection.HasProtection && !IsStructuredKind(kind.Kind))
      {
         WriteProtectedScalarProperty(ref writer, propLiteral, valueExpr, kind, protection, subjectIdVar);
         return;
      }

      if (kind.IsNullableValue)
      {
         writer.WriteLineInterpolated($"if ({valueExpr}.HasValue)");
         writer.OpenBody();
         WriteNonNullProperty(ref writer, propLiteral, $"{valueExpr}.Value", kind, protection, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLineInterpolated($"writer.WriteNull({propLiteral});");
         writer.CloseBody();
         return;
      }

      if (kind.IsReferenceType && kind.Kind != AuditPropertyTypeKind.String)
      {
         writer.WriteLineInterpolated($"if ({valueExpr} is not null)");
         writer.OpenBody();
         WriteNonNullProperty(ref writer, propLiteral, valueExpr, kind, protection, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLineInterpolated($"writer.WriteNull({propLiteral});");
         writer.CloseBody();
         return;
      }

      WriteNonNullProperty(ref writer, propLiteral, valueExpr, kind, protection, subjectIdVar, ref varCounter);
   }

   private static void WriteNonNullProperty(
      ref CodeTextWriter writer,
      string propLiteral,
      string expr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar,
      ref int varCounter)
   {
      switch (kind.Kind)
      {
         case AuditPropertyTypeKind.Array:
         case AuditPropertyTypeKind.List:
         case AuditPropertyTypeKind.HashSet:
         {
            var itemVar = $"__it{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLineInterpolated($"writer.WriteStartArray({propLiteral});");
            writer.WriteLineInterpolated($"foreach (var {itemVar} in {expr})");
            writer.OpenBody();
            WriteTypedValue(ref writer, itemVar, kind.ElementKind!, protection, subjectIdVar, ref varCounter);
            writer.CloseBody();
            writer.WriteLine("writer.WriteEndArray();");
            break;
         }

         case AuditPropertyTypeKind.StringDictionary:
         {
            var kvVar = $"__kv{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLineInterpolated($"writer.WriteStartObject({propLiteral});");
            writer.WriteLineInterpolated($"foreach (var {kvVar} in {expr})");
            writer.OpenBody();
            writer.WriteLineInterpolated($"writer.WritePropertyName({kvVar}.Key);");
            WriteTypedValue(ref writer, $"{kvVar}.Value", kind.ElementKind!, protection, subjectIdVar, ref varCounter);
            writer.CloseBody();
            writer.WriteLine("writer.WriteEndObject();");
            break;
         }

         case AuditPropertyTypeKind.NestedObject:
         {
            var objVar = $"__obj{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLineInterpolated($"var {objVar} = {expr};");
            writer.WriteLineInterpolated($"writer.WriteStartObject({propLiteral});");

            var nested = kind.NestedProperties.Array;

            for (var i = 0; i < nested.Length; i++)
            {
               if (nested[i].IsIgnored)
               {
                  continue;
               }

               WriteJsonProperty(
                  ref writer,
                  nested[i].JsonName,
                  $"{objVar}.{AuditCodeFormattingHelper.EscapeIdentifier(nested[i].Name)}",
                  nested[i],
                  protection,
                  subjectIdVar,
                  ref varCounter);
            }

            writer.WriteLine("writer.WriteEndObject();");
            break;
         }

         case AuditPropertyTypeKind.String:
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr});");
            break;

         case AuditPropertyTypeKind.Bool:
            writer.WriteLineInterpolated($"writer.WriteBoolean({propLiteral}, {expr});");
            break;

         case AuditPropertyTypeKind.Int32:
         case AuditPropertyTypeKind.Int64:
         case AuditPropertyTypeKind.Int16:
         case AuditPropertyTypeKind.Byte:
         case AuditPropertyTypeKind.SByte:
         case AuditPropertyTypeKind.UInt16:
         case AuditPropertyTypeKind.UInt32:
         case AuditPropertyTypeKind.UInt64:
         case AuditPropertyTypeKind.Double:
         case AuditPropertyTypeKind.Float:
         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"writer.WriteNumber({propLiteral}, {expr});");
            break;

         case AuditPropertyTypeKind.Char:
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr}.ToString());");
            break;

         case AuditPropertyTypeKind.Guid:
         case AuditPropertyTypeKind.DateTime:
         case AuditPropertyTypeKind.DateTimeOffset:
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr});");
            break;

         case AuditPropertyTypeKind.TimeSpan:
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr}.ToString(\"c\", global::System.Globalization.CultureInfo.InvariantCulture));");
            break;

         case AuditPropertyTypeKind.DateOnly:
         case AuditPropertyTypeKind.TimeOnly:
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr}.ToString(\"O\", global::System.Globalization.CultureInfo.InvariantCulture));");
            break;

         default:
            if (kind.IsFormattable)
            {
               writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, __FormatInvariant({expr}));");
            }
            else
            {
               writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr}.ToString());");
            }
            break;
      }
   }

   private static void WriteTypedValue(
      ref CodeTextWriter writer,
      string expr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar,
      ref int varCounter)
   {
      if (protection.HasProtection && !IsStructuredKind(kind.Kind))
      {
         WriteProtectedScalarValue(ref writer, expr, kind, protection, subjectIdVar);
         return;
      }

      if (kind.IsNullableValue)
      {
         writer.WriteLineInterpolated($"if ({expr}.HasValue)");
         writer.OpenBody();
         WriteNonNullValue(ref writer, $"{expr}.Value", kind, protection, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("writer.WriteNullValue();");
         writer.CloseBody();
         return;
      }

      if (kind.IsReferenceType && kind.Kind != AuditPropertyTypeKind.String)
      {
         writer.WriteLineInterpolated($"if ({expr} is not null)");
         writer.OpenBody();
         WriteNonNullValue(ref writer, expr, kind, protection, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("writer.WriteNullValue();");
         writer.CloseBody();
         return;
      }

      WriteNonNullValue(ref writer, expr, kind, protection, subjectIdVar, ref varCounter);
   }

   private static void WriteNonNullValue(
      ref CodeTextWriter writer,
      string expr,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      string subjectIdVar,
      ref int varCounter)
   {
      switch (kind.Kind)
      {
         case AuditPropertyTypeKind.String:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr});");
            break;

         case AuditPropertyTypeKind.Bool:
            writer.WriteLineInterpolated($"writer.WriteBooleanValue({expr});");
            break;

         case AuditPropertyTypeKind.Int32:
         case AuditPropertyTypeKind.Int64:
         case AuditPropertyTypeKind.Int16:
         case AuditPropertyTypeKind.Byte:
         case AuditPropertyTypeKind.SByte:
         case AuditPropertyTypeKind.UInt16:
         case AuditPropertyTypeKind.UInt32:
         case AuditPropertyTypeKind.UInt64:
         case AuditPropertyTypeKind.Double:
         case AuditPropertyTypeKind.Float:
         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"writer.WriteNumberValue({expr});");
            break;

         case AuditPropertyTypeKind.Char:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr}.ToString());");
            break;

         case AuditPropertyTypeKind.Guid:
         case AuditPropertyTypeKind.DateTime:
         case AuditPropertyTypeKind.DateTimeOffset:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr});");
            break;

         case AuditPropertyTypeKind.TimeSpan:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr}.ToString(\"c\", global::System.Globalization.CultureInfo.InvariantCulture));");
            break;

         case AuditPropertyTypeKind.DateOnly:
         case AuditPropertyTypeKind.TimeOnly:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr}.ToString(\"O\", global::System.Globalization.CultureInfo.InvariantCulture));");
            break;

         case AuditPropertyTypeKind.Array:
         case AuditPropertyTypeKind.List:
         case AuditPropertyTypeKind.HashSet:
         {
            var itemVar = $"__it{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLine("writer.WriteStartArray();");
            writer.WriteLineInterpolated($"foreach (var {itemVar} in {expr})");
            writer.OpenBody();
            WriteTypedValue(ref writer, itemVar, kind.ElementKind!, protection, subjectIdVar, ref varCounter);
            writer.CloseBody();
            writer.WriteLine("writer.WriteEndArray();");
            break;
         }

         case AuditPropertyTypeKind.StringDictionary:
         {
            var kvVar = $"__kv{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLine("writer.WriteStartObject();");
            writer.WriteLineInterpolated($"foreach (var {kvVar} in {expr})");
            writer.OpenBody();
            writer.WriteLineInterpolated($"writer.WritePropertyName({kvVar}.Key);");
            WriteTypedValue(ref writer, $"{kvVar}.Value", kind.ElementKind!, protection, subjectIdVar, ref varCounter);
            writer.CloseBody();
            writer.WriteLine("writer.WriteEndObject();");
            break;
         }

         case AuditPropertyTypeKind.NestedObject:
         {
            var objVar = $"__no{(varCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLineInterpolated($"var {objVar} = {expr};");
            writer.WriteLine("writer.WriteStartObject();");

            var nested = kind.NestedProperties.Array;

            for (var i = 0; i < nested.Length; i++)
            {
               if (nested[i].IsIgnored)
               {
                  continue;
               }

               WriteJsonProperty(
                  ref writer,
                  nested[i].JsonName,
                  $"{objVar}.{AuditCodeFormattingHelper.EscapeIdentifier(nested[i].Name)}",
                  nested[i],
                  protection,
                  subjectIdVar,
                  ref varCounter);
            }

            writer.WriteLine("writer.WriteEndObject();");
            break;
         }

         default:
            if (kind.IsFormattable)
            {
               writer.WriteLineInterpolated($"writer.WriteStringValue(__FormatInvariant({expr}));");
            }
            else
            {
               writer.WriteLineInterpolated($"writer.WriteStringValue({expr}.ToString());");
            }
            break;
      }
   }

   private static void WriteJsonPropertyRead(
      ref CodeTextWriter writer,
      string targetVar,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      ref int readCounter)
   {
      if (protection.HasProtection && !IsStructuredKind(kind.Kind))
      {
         if ((protection.IsRedacted || protection.IsHashed) && kind.Kind != AuditPropertyTypeKind.String)
         {
            writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            return;
         }

         if (protection.IsPersonalData)
         {
            var aadNameLiteral = AuditCodeFormattingHelper.FormatLiteral(protection.AadName);
            var rawVar = $"__rawPii{(readCounter++).ToString(CultureInfo.InvariantCulture)}";
            var plainVar = $"__plainPii{(readCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.Null)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"{targetVar} = default!;");
            writer.CloseBody();
            writer.WriteLine("else if (reader.TokenType == global::System.Text.Json.JsonTokenType.String)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"var {rawVar} = reader.GetString();");
            writer.WriteLineInterpolated($"var {plainVar} = protector is not null ? protector.Unprotect({aadNameLiteral}, {rawVar}) : {rawVar};");

            if (kind.Kind == AuditPropertyTypeKind.String)
            {
               writer.WriteLineInterpolated($"{targetVar} = {plainVar}!;");
            }
            else
            {
               writer.WriteLineInterpolated($"if ({plainVar} is not null)");
               writer.OpenBody();
               WriteParsePersonalDataString(ref writer, plainVar, targetVar, kind, ref readCounter);
               writer.CloseBody();
            }

            writer.CloseBody();
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray)");
            writer.OpenBody();
            writer.WriteLine("reader.Skip();");
            writer.CloseBody();
            return;
         }
      }

      var nextProtection = IsStructuredKind(kind.Kind) ? protection : AuditProtectionContext.None;
      WriteTypedValueRead(ref writer, targetVar, kind, nextProtection, ref readCounter);
   }

   internal static void WriteParsePersonalDataString(
      ref CodeTextWriter writer,
      string plainVar,
      string targetVar,
      AuditTypeKindSpec kind,
      ref int readCounter,
      string? parsedFlagVar = null)
   {
      var id = readCounter++;
      var assign = parsedFlagVar is null
         ? $"{targetVar} = __pv{id};"
         : $"{{ {targetVar} = __pv{id}; {parsedFlagVar} = true; }}";
      var charAssign = parsedFlagVar is null
         ? $"{targetVar} = {plainVar}[0];"
         : $"{{ {targetVar} = {plainVar}[0]; {parsedFlagVar} = true; }}";

      switch (kind.Kind)
      {
         case AuditPropertyTypeKind.Bool:
            writer.WriteLineInterpolated($"if (bool.TryParse({plainVar}, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Int32:
            writer.WriteLineInterpolated($"if (int.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Int64:
            writer.WriteLineInterpolated($"if (long.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Int16:
            writer.WriteLineInterpolated($"if (short.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Byte:
            writer.WriteLineInterpolated($"if (byte.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.SByte:
            writer.WriteLineInterpolated($"if (sbyte.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.UInt16:
            writer.WriteLineInterpolated($"if (ushort.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.UInt32:
            writer.WriteLineInterpolated($"if (uint.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.UInt64:
            writer.WriteLineInterpolated($"if (ulong.TryParse({plainVar}, global::System.Globalization.NumberStyles.Integer, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Double:
            writer.WriteLineInterpolated($"if (double.TryParse({plainVar}, global::System.Globalization.NumberStyles.Float, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Float:
            writer.WriteLineInterpolated($"if (float.TryParse({plainVar}, global::System.Globalization.NumberStyles.Float, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"if (decimal.TryParse({plainVar}, global::System.Globalization.NumberStyles.Number, global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Char:
            writer.WriteLineInterpolated($"if ({plainVar}.Length == 1) {charAssign}");
            break;

         case AuditPropertyTypeKind.Guid:
            writer.WriteLineInterpolated($"if (global::System.Guid.TryParse({plainVar}, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.DateTime:
            writer.WriteLineInterpolated($"if (global::System.DateTime.TryParse({plainVar}, global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.RoundtripKind, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.DateTimeOffset:
            writer.WriteLineInterpolated($"if (global::System.DateTimeOffset.TryParse({plainVar}, global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.RoundtripKind, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.TimeSpan:
            writer.WriteLineInterpolated($"if (global::System.TimeSpan.TryParseExact({plainVar}, \"c\", global::System.Globalization.CultureInfo.InvariantCulture, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.DateOnly:
            writer.WriteLineInterpolated($"if (global::System.DateOnly.TryParseExact({plainVar}, \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __pv{id}) || global::System.DateOnly.TryParse({plainVar}, global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.TimeOnly:
            writer.WriteLineInterpolated($"if (global::System.TimeOnly.TryParseExact({plainVar}, \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __pv{id}) || global::System.TimeOnly.TryParse({plainVar}, global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.Enum:
            writer.WriteLineInterpolated($"if (global::System.Enum.TryParse<{kind.UnderlyingFqn}>({plainVar}, ignoreCase: true, out var __pv{id})) {assign}");
            break;

         case AuditPropertyTypeKind.ParsableString:
            writer.WriteLineInterpolated($"if (__TryParse<{kind.UnderlyingFqn}>({plainVar}, out var __pv{id})) {assign}");
            break;
      }
   }

   private static void WriteTypedValueRead(
      ref CodeTextWriter writer,
      string targetVar,
      AuditTypeKindSpec kind,
      AuditProtectionContext protection,
      ref int readCounter)
   {
      if (protection.HasProtection && !IsStructuredKind(kind.Kind))
      {
         WriteJsonPropertyRead(ref writer, targetVar, kind, protection, ref readCounter);
         return;
      }

      writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.Null)");
      writer.OpenBody();
      writer.WriteLineInterpolated($"{targetVar} = default!;");
      writer.CloseBody();
      writer.WriteLine("else");
      writer.OpenBody();

      switch (kind.Kind)
      {
         case AuditPropertyTypeKind.String:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String) {targetVar} = reader.GetString()!;");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Bool:
            writer.WriteLineInterpolated($"if (reader.TokenType is global::System.Text.Json.JsonTokenType.True or global::System.Text.Json.JsonTokenType.False) {targetVar} = reader.GetBoolean();");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Int32:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetInt32(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Int64:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetInt64(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Int16:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetInt16(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Byte:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetByte(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.SByte:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetSByte(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.UInt16:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetUInt16(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.UInt32:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetUInt32(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.UInt64:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetUInt64(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Double:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetDouble(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Float:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetSingle(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.Number && reader.TryGetDecimal(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Char:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && reader.GetString() is {{ Length: 1 }} __ch{readCounter}) {targetVar} = __ch{readCounter++}[0];");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Guid:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && reader.TryGetGuid(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.DateTime:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && reader.TryGetDateTime(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.DateTimeOffset:
            writer.WriteLineInterpolated($"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && reader.TryGetDateTimeOffset(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.TimeSpan:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.TimeSpan.TryParseExact(reader.GetString(), \"c\", global::System.Globalization.CultureInfo.InvariantCulture, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.DateOnly:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.DateOnly.TryParseExact(reader.GetString(), \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.TimeOnly:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.TimeOnly.TryParseExact(reader.GetString(), \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.Enum:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.Enum.TryParse<{kind.UnderlyingFqn}>(reader.GetString(), ignoreCase: true, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;

         case AuditPropertyTypeKind.ParsableString:
         {
            var id = readCounter++;

            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && __TryParse<{kind.UnderlyingFqn}>(reader.GetString(), out var __v{id})) {targetVar} = __v{id};");
            writer.WriteLine("else if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;
         }

         case AuditPropertyTypeKind.Array:
         case AuditPropertyTypeKind.List:
         case AuditPropertyTypeKind.HashSet:
         {
            var listVar = $"__list{(readCounter++).ToString(CultureInfo.InvariantCulture)}";
            var elemVar = $"__el{(readCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartArray)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"var {listVar} = new global::System.Collections.Generic.List<{kind.ElementTypeFqn}>();");
            writer.WriteLine("while (reader.Read() && reader.TokenType != global::System.Text.Json.JsonTokenType.EndArray)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"{kind.ElementTypeFqn} {elemVar} = default!;");
            WriteTypedValueRead(ref writer, elemVar, kind.ElementKind!, protection, ref readCounter);
            writer.WriteLineInterpolated($"{listVar}.Add({elemVar});");
            writer.CloseBody();

            if (kind.Kind == AuditPropertyTypeKind.Array)
            {
               writer.WriteLineInterpolated($"{targetVar} = {listVar}.ToArray();");
            }
            else if (kind.Kind == AuditPropertyTypeKind.HashSet)
            {
               writer.WriteLineInterpolated($"{targetVar} = new global::System.Collections.Generic.HashSet<{kind.ElementTypeFqn}>({listVar});");
            }
            else
            {
               writer.WriteLineInterpolated($"{targetVar} = {listVar};");
            }

            writer.CloseBody();
            writer.WriteLine("else if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartObject)");
            writer.OpenBody();
            writer.WriteLine("reader.Skip();");
            writer.CloseBody();
            break;
         }

         case AuditPropertyTypeKind.StringDictionary:
         {
            var dictVar = $"__dict{(readCounter++).ToString(CultureInfo.InvariantCulture)}";
            var keyVar = $"__dk{(readCounter++).ToString(CultureInfo.InvariantCulture)}";
            var valVar = $"__dv{(readCounter++).ToString(CultureInfo.InvariantCulture)}";

            writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartObject)");
            writer.OpenBody();
            writer.WriteLineInterpolated($"var {dictVar} = new global::System.Collections.Generic.Dictionary<string, {kind.ElementTypeFqn}>();");
            writer.WriteLine("while (reader.Read() && reader.TokenType != global::System.Text.Json.JsonTokenType.EndObject)");
            writer.OpenBody();
            writer.WriteLine("if (reader.TokenType != global::System.Text.Json.JsonTokenType.PropertyName) continue;");
            writer.WriteLineInterpolated($"var {keyVar} = reader.GetString() ?? string.Empty;");
            writer.WriteLine("if (!reader.Read()) break;");
            writer.WriteLineInterpolated($"{kind.ElementTypeFqn} {valVar} = default!;");
            WriteTypedValueRead(ref writer, valVar, kind.ElementKind!, protection, ref readCounter);
            writer.WriteLineInterpolated($"{dictVar}[{keyVar}] = {valVar};");
            writer.CloseBody();
            writer.WriteLineInterpolated($"{targetVar} = {dictVar};");
            writer.CloseBody();
            writer.WriteLine("else if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartArray)");
            writer.OpenBody();
            writer.WriteLine("reader.Skip();");
            writer.CloseBody();
            break;
         }

         case AuditPropertyTypeKind.NestedObject:
            writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartObject)");
            writer.OpenBody();

            if (kind.NestedCanConstruct)
            {
               WriteObjectReaderBody(
                  ref writer,
                  kind.UnderlyingFqn,
                  kind.NestedHasPositionalConstructor,
                  kind.NestedConstructorParameterNames,
                  kind.NestedProperties,
                  protection,
                  targetVar,
                  ref readCounter);
            }
            else
            {
               writer.WriteLine("reader.Skip();");
            }

            writer.CloseBody();
            writer.WriteLine("else if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartArray)");
            writer.OpenBody();
            writer.WriteLine("reader.Skip();");
            writer.CloseBody();
            break;

         default:
            writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
            break;
      }

      writer.CloseBody();
   }

   private static AuditPropertySpec? FindPropertyIgnoreCase(AuditPropertySpec[] properties, string name)
   {
      for (var i = 0; i < properties.Length; i++)
      {
         if (string.Equals(properties[i].Name, name, StringComparison.OrdinalIgnoreCase))
         {
            return properties[i];
         }
      }

      return null;
   }
}
