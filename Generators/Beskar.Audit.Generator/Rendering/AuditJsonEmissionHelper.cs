using System.Globalization;
using Beskar.Audit.Generator.Helpers.Code;
using Beskar.Audit.Generator.Helpers.Memory;
using Beskar.Audit.Generator.Models;

namespace Beskar.Audit.Generator.Rendering;

internal static class AuditJsonEmissionHelper
{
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
      var propLiteral = AuditCodeFormattingHelper.FormatLiteral(jsonPropertyName);

      if (property.IsPersonalData)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, property.TypeKind);
         var nameLiteral = AuditCodeFormattingHelper.FormatLiteral(property.Name);

         writer.WriteLineInterpolated(
            $"writer.WriteString({propLiteral}, protector is not null ? protector.Protect({subjectIdVar}, {nameLiteral}, {strExpr}) : redactor.Redact({strExpr}, global::Beskar.Audit.Contracts.Enums.AuditRedactionMode.Full, \"***\"));");
         return;
      }

      if (property.IsRedacted)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, property.TypeKind);
         var maskLiteral = AuditCodeFormattingHelper.FormatLiteral(property.RedactMask);

         writer.WriteLineInterpolated(
            $"writer.WriteString({propLiteral}, redactor.Redact({strExpr}, (global::Beskar.Audit.Contracts.Enums.AuditRedactionMode){property.RedactMode}, {maskLiteral}));");
         return;
      }

      if (property.IsHashed)
      {
         var strExpr = AuditCodeFormattingHelper.EmitToInvariantString(valueExpr, property.TypeKind);
         writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, redactor.Hash({strExpr}));");
         return;
      }

      WriteTypedProperty(ref writer, propLiteral, valueExpr, property.TypeKind, subjectIdVar, ref varCounter);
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

         writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(jsonLower)}:");

         if (!string.Equals(jsonLower, clrLower, StringComparison.Ordinal))
         {
            writer.WriteLineInterpolated($"case {AuditCodeFormattingHelper.FormatLiteral(clrLower)}:");
         }

         writer.UpIndent();
         WriteJsonPropertyRead(ref writer, $"{prefix}{property.Name}", property, ref readCounter);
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

         for (var i = 0; i < ctorNames.Length; i++)
         {
            var matched = FindPropertyIgnoreCase(props, ctorNames[i]);
            args[i] = matched is not null ? $"{prefix}{matched.Name}" : "default!";
         }

         writer.WriteLineInterpolated($"{resultVar} = new {typeFqn}({string.Join(", ", args)});");
      }
      else
      {
         var settable = new List<string>();

         for (var i = 0; i < props.Length; i++)
         {
            if (props[i].HasSetter)
            {
               settable.Add($"{props[i].Name} = {prefix}{props[i].Name}");
            }
         }

         writer.WriteLineInterpolated($"{resultVar} = new {typeFqn} {{ {string.Join(", ", settable)} }};");
      }
   }

   private static void WriteTypedProperty(
      ref CodeTextWriter writer,
      string propLiteral,
      string valueExpr,
      AuditTypeKindSpec kind,
      string subjectIdVar,
      ref int varCounter)
   {
      if (kind.IsNullableValue)
      {
         writer.WriteLineInterpolated($"if ({valueExpr}.HasValue)");
         writer.OpenBody();
         WriteNonNullProperty(ref writer, propLiteral, $"{valueExpr}.Value", kind, subjectIdVar, ref varCounter);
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
         WriteNonNullProperty(ref writer, propLiteral, valueExpr, kind, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLineInterpolated($"writer.WriteNull({propLiteral});");
         writer.CloseBody();
         return;
      }

      WriteNonNullProperty(ref writer, propLiteral, valueExpr, kind, subjectIdVar, ref varCounter);
   }

   private static void WriteNonNullProperty(
      ref CodeTextWriter writer,
      string propLiteral,
      string expr,
      AuditTypeKindSpec kind,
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
            WriteTypedValue(ref writer, itemVar, kind.ElementKind!, subjectIdVar, ref varCounter);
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
            WriteTypedValue(ref writer, $"{kvVar}.Value", kind.ElementKind!, subjectIdVar, ref varCounter);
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

               WriteJsonProperty(ref writer, nested[i].JsonName, $"{objVar}.{nested[i].Name}", nested[i], subjectIdVar, ref varCounter);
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
         case AuditPropertyTypeKind.UInt32:
         case AuditPropertyTypeKind.UInt64:
         case AuditPropertyTypeKind.Double:
         case AuditPropertyTypeKind.Float:
         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"writer.WriteNumber({propLiteral}, {expr});");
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
            writer.WriteLineInterpolated($"writer.WriteString({propLiteral}, {expr}.ToString());");
            break;
      }
   }

   private static void WriteTypedValue(
      ref CodeTextWriter writer,
      string expr,
      AuditTypeKindSpec kind,
      string subjectIdVar,
      ref int varCounter)
   {
      if (kind.IsNullableValue)
      {
         writer.WriteLineInterpolated($"if ({expr}.HasValue)");
         writer.OpenBody();
         WriteNonNullValue(ref writer, $"{expr}.Value", kind, subjectIdVar, ref varCounter);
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
         WriteNonNullValue(ref writer, expr, kind, subjectIdVar, ref varCounter);
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("writer.WriteNullValue();");
         writer.CloseBody();
         return;
      }

      WriteNonNullValue(ref writer, expr, kind, subjectIdVar, ref varCounter);
   }

   private static void WriteNonNullValue(
      ref CodeTextWriter writer,
      string expr,
      AuditTypeKindSpec kind,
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
         case AuditPropertyTypeKind.UInt32:
         case AuditPropertyTypeKind.UInt64:
         case AuditPropertyTypeKind.Double:
         case AuditPropertyTypeKind.Float:
         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"writer.WriteNumberValue({expr});");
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

               WriteJsonProperty(ref writer, nested[i].JsonName, $"{objVar}.{nested[i].Name}", nested[i], subjectIdVar, ref varCounter);
            }

            writer.WriteLine("writer.WriteEndObject();");
            break;
         }

         default:
            writer.WriteLineInterpolated($"writer.WriteStringValue({expr}?.ToString());");
            break;
      }
   }

   private static void WriteJsonPropertyRead(
      ref CodeTextWriter writer,
      string targetVar,
      AuditPropertySpec property,
      ref int readCounter)
   {
      var kind = property.TypeKind;

      if ((property.IsRedacted || property.IsHashed) && kind.Kind != AuditPropertyTypeKind.String)
      {
         writer.WriteLine("if (reader.TokenType is global::System.Text.Json.JsonTokenType.StartObject or global::System.Text.Json.JsonTokenType.StartArray) reader.Skip();");
         return;
      }

      if (property.IsPersonalData && kind.Kind == AuditPropertyTypeKind.String)
      {
         var nameLiteral = AuditCodeFormattingHelper.FormatLiteral(property.Name);

         writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.Null)");
         writer.OpenBody();
         writer.WriteLineInterpolated($"{targetVar} = default!;");
         writer.CloseBody();
         writer.WriteLine("else");
         writer.OpenBody();
         writer.WriteLine("var __rawPii = reader.GetString();");
         writer.WriteLineInterpolated($"{targetVar} = (protector is not null ? protector.Unprotect({nameLiteral}, __rawPii) : __rawPii)!;");
         writer.CloseBody();
         return;
      }

      WriteTypedValueRead(ref writer, targetVar, kind, ref readCounter);
   }

   private static void WriteTypedValueRead(
      ref CodeTextWriter writer,
      string targetVar,
      AuditTypeKindSpec kind,
      ref int readCounter)
   {
      writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.Null)");
      writer.OpenBody();
      writer.WriteLineInterpolated($"{targetVar} = default!;");
      writer.CloseBody();
      writer.WriteLine("else");
      writer.OpenBody();

      switch (kind.Kind)
      {
         case AuditPropertyTypeKind.String:
            writer.WriteLineInterpolated($"{targetVar} = reader.GetString()!;");
            break;

         case AuditPropertyTypeKind.Bool:
            writer.WriteLineInterpolated($"if (reader.TokenType is global::System.Text.Json.JsonTokenType.True or global::System.Text.Json.JsonTokenType.False) {targetVar} = reader.GetBoolean();");
            break;

         case AuditPropertyTypeKind.Int32:
            writer.WriteLineInterpolated($"if (reader.TryGetInt32(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Int64:
            writer.WriteLineInterpolated($"if (reader.TryGetInt64(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Int16:
            writer.WriteLineInterpolated($"if (reader.TryGetInt16(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Byte:
            writer.WriteLineInterpolated($"if (reader.TryGetByte(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.UInt32:
            writer.WriteLineInterpolated($"if (reader.TryGetUInt32(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.UInt64:
            writer.WriteLineInterpolated($"if (reader.TryGetUInt64(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Double:
            writer.WriteLineInterpolated($"if (reader.TryGetDouble(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Float:
            writer.WriteLineInterpolated($"if (reader.TryGetSingle(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Decimal:
            writer.WriteLineInterpolated($"if (reader.TryGetDecimal(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Guid:
            writer.WriteLineInterpolated($"if (reader.TryGetGuid(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.DateTime:
            writer.WriteLineInterpolated($"if (reader.TryGetDateTime(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.DateTimeOffset:
            writer.WriteLineInterpolated($"if (reader.TryGetDateTimeOffset(out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.TimeSpan:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.TimeSpan.TryParseExact(reader.GetString(), \"c\", global::System.Globalization.CultureInfo.InvariantCulture, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.DateOnly:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.DateOnly.TryParseExact(reader.GetString(), \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.TimeOnly:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.TimeOnly.TryParseExact(reader.GetString(), \"O\", global::System.Globalization.CultureInfo.InvariantCulture, global::System.Globalization.DateTimeStyles.None, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.Enum:
            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && global::System.Enum.TryParse<{kind.UnderlyingFqn}>(reader.GetString(), ignoreCase: true, out var __v{readCounter})) {targetVar} = __v{readCounter++};");
            break;

         case AuditPropertyTypeKind.ParsableString:
         {
            var outType = kind.IsReferenceType ? kind.UnderlyingFqn + "?" : kind.UnderlyingFqn;
            var id = readCounter++;

            writer.WriteLineInterpolated(
               $"if (reader.TokenType == global::System.Text.Json.JsonTokenType.String && {kind.UnderlyingFqn}.TryParse(reader.GetString(), global::System.Globalization.CultureInfo.InvariantCulture, out {outType} __v{id})) {targetVar} = __v{id}!;");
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
            WriteTypedValueRead(ref writer, elemVar, kind.ElementKind!, ref readCounter);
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
            WriteTypedValueRead(ref writer, valVar, kind.ElementKind!, ref readCounter);
            writer.WriteLineInterpolated($"{dictVar}[{keyVar}] = {valVar};");
            writer.CloseBody();
            writer.WriteLineInterpolated($"{targetVar} = {dictVar};");
            writer.CloseBody();
            break;
         }

         case AuditPropertyTypeKind.NestedObject:
            writer.WriteLine("if (reader.TokenType == global::System.Text.Json.JsonTokenType.StartObject)");
            writer.OpenBody();
            WriteObjectReaderBody(
               ref writer,
               kind.UnderlyingFqn,
               kind.NestedHasPositionalConstructor,
               kind.NestedConstructorParameterNames,
               kind.NestedProperties,
               targetVar,
               ref readCounter);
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
