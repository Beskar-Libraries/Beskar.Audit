using System.Collections.Immutable;
using System.Globalization;
using Beskar.Audit.Generator.Helpers.Diagnostics;
using Beskar.Audit.Generator.Helpers.Memory;
using Beskar.Audit.Generator.Models;
using Beskar.Audit.Generator.Rendering;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Audit.Generator;

public sealed partial class AuditGenerator
{
   private static readonly SymbolDisplayFormat NullableFullyQualifiedFormat =
      SymbolDisplayFormat.FullyQualifiedFormat.AddMiscellaneousOptions(
         SymbolDisplayMiscellaneousOptions.IncludeNullableReferenceTypeModifier);

   private static readonly string[] SensitiveNameTokens =
   [
      "password", "passwd", "secret", "apikey", "api_key", "accesstoken", "refreshtoken",
      "authtoken", "bearertoken", "privatekey", "clientsecret", "connectionstring",
      "email", "phone", "mobile", "ssn", "socialsecurity", "taxid",
      "creditcard", "cardnumber", "cvv", "iban", "bankaccount",
      "ipaddress", "clientip", "actorip", "remoteip", "streetaddress", "homeaddress"
   ];

   private static AuditAssemblyLocalizationSpec TransformAssemblyLocalization(
      Compilation compilation,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      var defaultLanguage = "en";
      var strict = false;
      var declaredLanguages = new List<string>();
      var assemblyTemplates = new List<AuditAssemblyTemplateSpec>();
      var attributes = compilation.Assembly.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         ct.ThrowIfCancellationRequested();

         var attribute = attributes[i];

         if (IsAuditAttribute(attribute, AuditSupportedLanguagesAttributeName))
         {
            if (attribute.ConstructorArguments.Length > 0
               && attribute.ConstructorArguments[0].Kind == TypedConstantKind.Array)
            {
               var values = attribute.ConstructorArguments[0].Values;

               for (var j = 0; j < values.Length; j++)
               {
                  if (values[j].Value is string rawLanguage)
                  {
                     var normalized = AuditCodeFormattingHelper.NormalizeLanguageTag(rawLanguage);

                     if (normalized.Length > 0 && !declaredLanguages.Contains(normalized, StringComparer.Ordinal))
                     {
                        declaredLanguages.Add(normalized);
                     }
                  }
               }
            }

            var named = attribute.NamedArguments;

            for (var j = 0; j < named.Length; j++)
            {
               var argument = named[j];

               if (argument.Key == "DefaultLanguage"
                  && argument.Value.Value is string rawDefault
                  && !string.IsNullOrWhiteSpace(rawDefault))
               {
                  defaultLanguage = AuditCodeFormattingHelper.NormalizeLanguageTag(rawDefault);
               }
               else if (argument.Key == "Strict" && argument.Value.Value is bool strictValue)
               {
                  strict = strictValue;
               }
            }
         }
         else if (IsAuditAttribute(attribute, AuditEventTemplateAttributeName))
         {
            if (attribute.ConstructorArguments.Length >= 3
               && attribute.ConstructorArguments[0].Value is INamedTypeSymbol targetType
               && attribute.ConstructorArguments[1].Value is string rawLang
               && attribute.ConstructorArguments[2].Value is string template)
            {
               var normalized = AuditCodeFormattingHelper.NormalizeLanguageTag(rawLang);

               if (normalized.Length == 0)
               {
                  continue;
               }

               var fqn = targetType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
               var attrLocation = attribute.ApplicationSyntaxReference?.GetSyntax(ct).GetLocation();

               assemblyTemplates.Add(new AuditAssemblyTemplateSpec(
                  fqn,
                  normalized,
                  template,
                  LocationSpec.FromLocation(attrLocation)));
            }
         }
      }

      return new AuditAssemblyLocalizationSpec(
         defaultLanguage,
         strict,
         new SequenceArray<string>(declaredLanguages.ToArray()),
         new SequenceArray<AuditAssemblyTemplateSpec>(assemblyTemplates.ToArray()));
   }

   private static MaybeSpec<AuditEventSpec> TransformEvent(
      GeneratorAttributeSyntaxContext context,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (context.TargetSymbol is not INamedTypeSymbol typeSymbol)
      {
         return DiagnosticBuilder<AuditEventSpec>.CreateEmpty();
      }

      var eventAttribute = FindAttribute(context.Attributes, AuditEventAttributeName);

      if (eventAttribute is null)
      {
         return DiagnosticBuilder<AuditEventSpec>.CreateEmpty();
      }

      using var builder = DiagnosticBuilder<AuditEventSpec>.Create(8);

      var typeLocation = typeSymbol.Locations.Length > 0 ? typeSymbol.Locations[0] : Location.None;
      var hasBlockingError = false;

      if (!ValidateSupportedTypeShape(builder, typeSymbol, typeLocation, requireAssemblyAccessibility: true))
      {
         hasBlockingError = true;
      }

      if (!IsDeclaredPartialChain(typeSymbol, out var nonPartialType))
      {
         var nonPartialLocation = nonPartialType.Locations.Length > 0 ? nonPartialType.Locations[0] : typeLocation;
         builder.Add(AuditEventMustBePartialId, nonPartialLocation, nonPartialType.Name);
         hasBlockingError = true;
      }

      var rawCode = eventAttribute.ConstructorArguments.Length > 0
         ? eventAttribute.ConstructorArguments[0].Value as string
         : null;

      if (string.IsNullOrWhiteSpace(rawCode))
      {
         builder.Add(EmptyEventCodeId, typeLocation, typeSymbol.Name);
         hasBlockingError = true;
      }

      var compilation = context.SemanticModel.Compilation;

      ValidateRoleUniqueness(builder, typeSymbol, compilation, AuditScopeAttributeName, "AuditScope");
      ValidateRoleUniqueness(builder, typeSymbol, compilation, AuditActorAttributeName, "AuditActor");
      ValidateRoleUniqueness(builder, typeSymbol, compilation, AuditTargetAttributeName, "AuditTarget");
      ValidateRoleUniqueness(builder, typeSymbol, compilation, AuditSubjectAttributeName, "AuditSubject");
      ValidateConflictingProtections(builder, typeSymbol, compilation, typeSymbol, depth: 0, new HashSet<ISymbol?>(SymbolEqualityComparer.Default));
      ValidateSensitiveProperties(builder, typeSymbol, compilation, typeSymbol, depth: 0, new HashSet<ISymbol?>(SymbolEqualityComparer.Default));

      if (hasBlockingError)
      {
         return builder.Build();
      }

      ct.ThrowIfCancellationRequested();

      var code = rawCode!;
      var version = 1;
      string? category = null;
      byte severity = 1;
      string? template = null;
      string? defaultScopeType = null;
      string? defaultLanguage = null;

      var namedArguments = eventAttribute.NamedArguments;

      for (var i = 0; i < namedArguments.Length; i++)
      {
         var kv = namedArguments[i];

         switch (kv.Key)
         {
            case "Version" when kv.Value.Value is int v:
               version = v;
               break;
            case "Category" when kv.Value.Value is string s:
               category = s;
               break;
            case "Severity" when kv.Value.Value is byte b:
               severity = b;
               break;
            case "Severity" when kv.Value.Value is int si:
               severity = (byte)si;
               break;
            case "Template" when kv.Value.Value is string t:
               template = t;
               break;
            case "ScopeType" when kv.Value.Value is string st:
               defaultScopeType = st;
               break;
            case "DefaultLanguage" when kv.Value.Value is string dl && !string.IsNullOrWhiteSpace(dl):
               defaultLanguage = AuditCodeFormattingHelper.NormalizeLanguageTag(dl);
               break;
         }
      }

      if (string.IsNullOrWhiteSpace(category))
      {
         var dot = code.IndexOf('.');
         category = dot > 0 ? code.Substring(0, dot) : code;
      }

      var typeTemplates = ExtractTypeTemplates(typeSymbol, ct);
      var properties = ExtractProperties(typeSymbol, compilation, typeSymbol, depth: 0, out var hasPositionalCtor, out var ctorParamNames, out _);
      var hasUnsatisfiedRequiredMembers = hasPositionalCtor && HasUnsatisfiedRequiredMembers(typeSymbol, compilation);
      var ctorParams = ExtractConstructorParameters(typeSymbol, compilation, properties, out var hasPublicCtor);
      var isPublic = hasPublicCtor && IsTypeEffectivelyPublic(typeSymbol) && AllParameterTypesPublic(ctorParams);

      var spec = new AuditEventSpec(
         BuildTypeHeader(typeSymbol, compilation),
         typeSymbol.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat),
         code,
         version,
         category!,
         severity,
         template,
         defaultLanguage,
         defaultScopeType,
         hasPositionalCtor,
         hasUnsatisfiedRequiredMembers,
         ctorParamNames,
         ctorParams,
         isPublic,
         typeTemplates,
         properties,
         LocationSpec.FromLocation(typeLocation));

      return builder.Build(spec);
   }

   private static MaybeSpec<AuditDiffSpec> TransformDiff(
      GeneratorAttributeSyntaxContext context,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (context.TargetSymbol is not INamedTypeSymbol typeSymbol)
      {
         return DiagnosticBuilder<AuditDiffSpec>.CreateEmpty();
      }

      var diffAttribute = FindAttribute(context.Attributes, AuditDiffAttributeName);

      if (diffAttribute is null)
      {
         return DiagnosticBuilder<AuditDiffSpec>.CreateEmpty();
      }

      using var builder = DiagnosticBuilder<AuditDiffSpec>.Create(4);

      var typeLocation = typeSymbol.Locations.Length > 0 ? typeSymbol.Locations[0] : Location.None;
      var hasBlockingError = false;

      if (!ValidateSupportedTypeShape(builder, typeSymbol, typeLocation, requireAssemblyAccessibility: false))
      {
         hasBlockingError = true;
      }

      if (!IsDeclaredPartialChain(typeSymbol, out var nonPartialType))
      {
         var nonPartialLocation = nonPartialType.Locations.Length > 0 ? nonPartialType.Locations[0] : typeLocation;
         builder.Add(AuditDiffMustBePartialId, nonPartialLocation, nonPartialType.Name);
         hasBlockingError = true;
      }

      var rawCode = diffAttribute.ConstructorArguments.Length > 0
         ? diffAttribute.ConstructorArguments[0].Value as string
         : null;

      if (string.IsNullOrWhiteSpace(rawCode))
      {
         builder.Add(EmptyEventCodeId, typeLocation, typeSymbol.Name);
         hasBlockingError = true;
      }

      var compilation = context.SemanticModel.Compilation;

      ValidateConflictingProtections(builder, typeSymbol, compilation, typeSymbol, depth: 0, new HashSet<ISymbol?>(SymbolEqualityComparer.Default));
      ValidateSensitiveProperties(builder, typeSymbol, compilation, typeSymbol, depth: 0, new HashSet<ISymbol?>(SymbolEqualityComparer.Default));

      if (hasBlockingError)
      {
         return builder.Build();
      }

      ct.ThrowIfCancellationRequested();

      var code = rawCode!;
      var version = 1;
      string? category = null;
      byte severity = 1;
      string? defaultScopeType = null;

      var namedArguments = diffAttribute.NamedArguments;

      for (var i = 0; i < namedArguments.Length; i++)
      {
         var kv = namedArguments[i];

         switch (kv.Key)
         {
            case "Version" when kv.Value.Value is int v:
               version = v;
               break;
            case "Category" when kv.Value.Value is string s:
               category = s;
               break;
            case "Severity" when kv.Value.Value is byte b:
               severity = b;
               break;
            case "Severity" when kv.Value.Value is int si:
               severity = (byte)si;
               break;
            case "ScopeType" when kv.Value.Value is string st:
               defaultScopeType = st;
               break;
         }
      }

      if (string.IsNullOrWhiteSpace(category))
      {
         var dot = code.IndexOf('.');
         category = dot > 0 ? code.Substring(0, dot) : code;
      }

      var properties = ExtractProperties(typeSymbol, compilation, typeSymbol, depth: 0, out _, out _, out _);

      var spec = new AuditDiffSpec(
         BuildTypeHeader(typeSymbol, compilation),
         code,
         version,
         category!,
         severity,
         defaultScopeType,
         properties);

      return builder.Build(spec);
   }

   private static SequenceArray<AuditLocalizedTemplateSpec> ExtractTypeTemplates(
      INamedTypeSymbol typeSymbol,
      CancellationToken ct)
   {
      var templates = new List<AuditLocalizedTemplateSpec>();
      var attributes = typeSymbol.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         var attribute = attributes[i];

         if (!IsAuditAttribute(attribute, AuditTemplateAttributeName))
         {
            continue;
         }

         if (attribute.ConstructorArguments.Length < 2
            || attribute.ConstructorArguments[0].Value is not string rawLang
            || attribute.ConstructorArguments[1].Value is not string template)
         {
            continue;
         }

         var normalized = AuditCodeFormattingHelper.NormalizeLanguageTag(rawLang);

         if (normalized.Length == 0)
         {
            continue;
         }

         var attrLocation = attribute.ApplicationSyntaxReference?.GetSyntax(ct).GetLocation();

         templates.Add(new AuditLocalizedTemplateSpec(
            normalized,
            template,
            LocationSpec.FromLocation(attrLocation)));
      }

      return new SequenceArray<AuditLocalizedTemplateSpec>(templates.ToArray());
   }

   private static SequenceArray<AuditPropertySpec> ExtractProperties(
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol,
      int depth,
      out bool hasPositionalConstructor,
      out SequenceArray<string> constructorParameterNames,
      out IMethodSymbol? selectedPrimaryConstructor)
   {
      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, rootTypeSymbol);
      selectedPrimaryConstructor = primaryCtor;

      var properties = new List<AuditPropertySpec>();
      var propertyTypes = new List<ITypeSymbol>();
      var seenNames = new HashSet<string>(StringComparer.Ordinal);

      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object && !IsSystemNamespace(current.ContainingNamespace);
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is not IPropertySymbol prop)
            {
               continue;
            }

            if (prop.IsStatic
               || prop.IsIndexer
               || prop.GetMethod is null
               || prop.Name == "EqualityContract"
               || prop.ExplicitInterfaceImplementations.Length > 0)
            {
               continue;
            }

            if (!compilation.IsSymbolAccessibleWithin(prop.GetMethod, rootTypeSymbol))
            {
               continue;
            }

            if (!seenNames.Add(prop.Name))
            {
               continue;
            }

            var isIgnored = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditIgnoreAttributeName);
            var scopeAttr = FindMemberAttribute(prop, typeSymbol, primaryCtor, AuditScopeAttributeName);
            var isScope = scopeAttr is not null;
            var explicitScopeType = isScope
               && scopeAttr!.ConstructorArguments.Length > 0
               && scopeAttr.ConstructorArguments[0].Value is string scopeTypeValue
               ? scopeTypeValue
               : null;

            var isActor = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditActorAttributeName);
            var isTarget = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditTargetAttributeName);
            var isSubject = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditSubjectAttributeName);

            var entityAttr = FindMemberAttribute(prop, typeSymbol, primaryCtor, AuditEntityAttributeName);
            var entityType = entityAttr is not null
               && entityAttr.ConstructorArguments.Length > 0
               && entityAttr.ConstructorArguments[0].Value is string rawEntityType
               && !string.IsNullOrWhiteSpace(rawEntityType)
               ? rawEntityType
               : null;

            var redactAttr = FindMemberAttribute(prop, typeSymbol, primaryCtor, AuditRedactAttributeName);
            var isRedacted = redactAttr is not null;
            byte redactMode = 0;
            var redactMask = "***";

            if (redactAttr is not null)
            {
               if (redactAttr.ConstructorArguments.Length > 0)
               {
                  if (redactAttr.ConstructorArguments[0].Value is byte byteMode)
                  {
                     redactMode = byteMode;
                  }
                  else if (redactAttr.ConstructorArguments[0].Value is int intMode)
                  {
                     redactMode = (byte)intMode;
                  }
               }

               var redactNamed = redactAttr.NamedArguments;

               for (var j = 0; j < redactNamed.Length; j++)
               {
                  if (redactNamed[j].Key == "Mask" && redactNamed[j].Value.Value is string mask)
                  {
                     redactMask = mask;
                  }
               }
            }

            var isHashed = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditHashAttributeName);
            var isPersonalData = HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditPersonalDataAttributeName);
            var hasSetter = prop.SetMethod is not null
               && prop.SetMethod.DeclaredAccessibility is Accessibility.Public or Accessibility.Internal or Accessibility.ProtectedOrInternal
               && compilation.IsSymbolAccessibleWithin(prop.SetMethod, rootTypeSymbol);

            var propNameAttr = FindMemberAttribute(prop, typeSymbol, primaryCtor, AuditPropertyNameAttributeName);
            var explicitJsonName = propNameAttr is not null
               && propNameAttr.ConstructorArguments.Length > 0
               && propNameAttr.ConstructorArguments[0].Value is string customName
               && !string.IsNullOrWhiteSpace(customName)
               ? customName
               : null;

            var jsonName = explicitJsonName ?? AuditCodeFormattingHelper.ToCamelCase(prop.Name);
            var typeKind = ClassifyType(prop.Type, compilation, rootTypeSymbol, depth);

            properties.Add(new AuditPropertySpec(
               prop.Name,
               jsonName,
               prop.Type.ToDisplayString(NullableFullyQualifiedFormat),
               typeKind,
               isIgnored,
               isScope,
               explicitScopeType,
               isActor,
               isTarget,
               isSubject,
               entityType,
               isRedacted,
               redactMode,
               redactMask,
               isHashed,
               isPersonalData,
               hasSetter));

            propertyTypes.Add(prop.Type);
         }
      }

      hasPositionalConstructor = primaryCtor is { Parameters.Length: > 0 };

      if (primaryCtor is { Parameters.Length: > 0 })
      {
         var paramNames = new string[primaryCtor.Parameters.Length];

         for (var i = 0; i < paramNames.Length; i++)
         {
            var param = primaryCtor.Parameters[i];
            var matchedName = string.Empty;

            for (var j = 0; j < properties.Count; j++)
            {
               if (string.Equals(properties[j].Name, param.Name, StringComparison.OrdinalIgnoreCase)
                  && IsPropertyAssignableToParameter(compilation, propertyTypes[j], param.Type))
               {
                  matchedName = properties[j].Name;
                  break;
               }
            }

            paramNames[i] = matchedName;
         }

         constructorParameterNames = new SequenceArray<string>(paramNames);
      }
      else
      {
         constructorParameterNames = [];
      }

      return new SequenceArray<AuditPropertySpec>(properties.ToArray());
   }

   private static bool IsPropertyAssignableToParameter(
      Compilation compilation,
      ITypeSymbol propertyType,
      ITypeSymbol parameterType)
   {
      if (SymbolEqualityComparer.Default.Equals(propertyType, parameterType))
      {
         return true;
      }

      if (compilation is CSharpCompilation csCompilation)
      {
         var conversion = csCompilation.ClassifyConversion(propertyType, parameterType);
         return conversion.IsImplicit;
      }

      return false;
   }

   private static AuditTypeKindSpec ClassifyType(
      ITypeSymbol type,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol,
      int depth)
   {
      var isNullableValue = type is INamedTypeSymbol { OriginalDefinition.SpecialType: SpecialType.System_Nullable_T };
      var underlying = isNullableValue ? ((INamedTypeSymbol)type).TypeArguments[0] : type;
      var isReferenceType = !type.IsValueType;
      var underlyingFqn = underlying.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);

      switch (underlying.SpecialType)
      {
         case SpecialType.System_String:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.String, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Boolean:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Bool, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Int32:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Int32, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Int64:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Int64, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Int16:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Int16, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Byte:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Byte, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_SByte:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.SByte, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_UInt16:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.UInt16, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_UInt32:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.UInt32, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_UInt64:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.UInt64, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Double:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Double, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Single:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Float, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Decimal:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Decimal, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_Char:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Char, isNullableValue, isReferenceType, underlyingFqn);
         case SpecialType.System_DateTime:
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.DateTime, isNullableValue, isReferenceType, underlyingFqn);
      }

      var metadataName = underlying.ToDisplayString();

      switch (metadataName)
      {
         case "System.Guid":
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Guid, isNullableValue, isReferenceType, underlyingFqn);
         case "System.DateTimeOffset":
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.DateTimeOffset, isNullableValue, isReferenceType, underlyingFqn);
         case "System.TimeSpan":
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.TimeSpan, isNullableValue, isReferenceType, underlyingFqn);
         case "System.DateOnly":
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.DateOnly, isNullableValue, isReferenceType, underlyingFqn);
         case "System.TimeOnly":
            return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.TimeOnly, isNullableValue, isReferenceType, underlyingFqn);
      }

      if (underlying.TypeKind == TypeKind.Enum)
      {
         return AuditTypeKindSpec.Simple(AuditPropertyTypeKind.Enum, isNullableValue, isReferenceType, underlyingFqn);
      }

      if (underlying is IArrayTypeSymbol { Rank: 1 } arraySymbol && depth < 3)
      {
         var elementKind = ClassifyType(arraySymbol.ElementType, compilation, rootTypeSymbol, depth + 1);

         return new AuditTypeKindSpec(
            AuditPropertyTypeKind.Array,
            isNullableValue,
            isReferenceType,
            underlyingFqn,
            IsFormattable: false,
            elementKind,
            arraySymbol.ElementType.ToDisplayString(NullableFullyQualifiedFormat),
            NestedProperties: [],
            NestedHasPositionalConstructor: false,
            NestedConstructorParameterNames: [],
            NestedCanConstruct: true);
      }

      if (underlying is INamedTypeSymbol genericSymbol && genericSymbol.IsGenericType && depth < 3)
      {
         var originalName = genericSymbol.OriginalDefinition.ToDisplayString();

         if (originalName is "System.Collections.Generic.List<T>"
            or "System.Collections.Generic.IReadOnlyList<T>"
            or "System.Collections.Generic.IList<T>"
            or "System.Collections.Generic.ICollection<T>"
            or "System.Collections.Generic.IReadOnlyCollection<T>"
            or "System.Collections.Generic.IEnumerable<T>"
            or "System.Collections.Generic.HashSet<T>")
         {
            var elementType = genericSymbol.TypeArguments[0];
            var elementKind = ClassifyType(elementType, compilation, rootTypeSymbol, depth + 1);
            var collectionKind = originalName == "System.Collections.Generic.HashSet<T>"
               ? AuditPropertyTypeKind.HashSet
               : AuditPropertyTypeKind.List;

            return new AuditTypeKindSpec(
               collectionKind,
               isNullableValue,
               isReferenceType,
               underlyingFqn,
               IsFormattable: false,
               elementKind,
               elementType.ToDisplayString(NullableFullyQualifiedFormat),
               NestedProperties: [],
               NestedHasPositionalConstructor: false,
               NestedConstructorParameterNames: [],
               NestedCanConstruct: true);
         }

         if ((originalName is "System.Collections.Generic.Dictionary<TKey, TValue>"
               or "System.Collections.Generic.IDictionary<TKey, TValue>"
               or "System.Collections.Generic.IReadOnlyDictionary<TKey, TValue>")
            && genericSymbol.TypeArguments[0].SpecialType == SpecialType.System_String)
         {
            var valueType = genericSymbol.TypeArguments[1];
            var valueKind = ClassifyType(valueType, compilation, rootTypeSymbol, depth + 1);

            return new AuditTypeKindSpec(
               AuditPropertyTypeKind.StringDictionary,
               isNullableValue,
               isReferenceType,
               underlyingFqn,
               IsFormattable: false,
               valueKind,
               valueType.ToDisplayString(NullableFullyQualifiedFormat),
               NestedProperties: [],
               NestedHasPositionalConstructor: false,
               NestedConstructorParameterNames: [],
               NestedCanConstruct: true);
         }
      }

      var isFormattable = ImplementsFormattable(underlying);

      if (ImplementsSelfParsable(underlying))
      {
         return AuditTypeKindSpec.Simple(
            AuditPropertyTypeKind.ParsableString,
            isNullableValue,
            isReferenceType,
            underlyingFqn,
            isFormattable);
      }

      if (underlying is INamedTypeSymbol nestedSymbol
         && depth < 3
         && nestedSymbol.TypeKind is TypeKind.Class or TypeKind.Struct
         && !IsSystemNamespace(nestedSymbol.ContainingNamespace))
      {
         var nestedProps = ExtractProperties(
            nestedSymbol,
            compilation,
            rootTypeSymbol,
            depth + 1,
            out var hasPos,
            out var ctorNames,
            out var nestedCtor);

         if (nestedProps.Length > 0)
         {
            var canConstruct = CanConstructNestedType(nestedSymbol, compilation, rootTypeSymbol, nestedProps, nestedCtor);

            return new AuditTypeKindSpec(
               AuditPropertyTypeKind.NestedObject,
               isNullableValue,
               isReferenceType,
               underlyingFqn,
               isFormattable,
               ElementKind: null,
               ElementTypeFqn: null,
               nestedProps,
               hasPos,
               ctorNames,
               canConstruct);
         }
      }

      return AuditTypeKindSpec.Simple(
         AuditPropertyTypeKind.OtherToString,
         isNullableValue,
         isReferenceType,
         underlyingFqn,
         isFormattable);
   }

   private static bool CanConstructNestedType(
      INamedTypeSymbol nestedSymbol,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol,
      SequenceArray<AuditPropertySpec> nestedProps,
      IMethodSymbol? nestedCtor)
   {
      if (nestedSymbol.IsAbstract || nestedSymbol.IsStatic)
      {
         return false;
      }

      if (nestedCtor is { Parameters.Length: > 0 })
      {
         if (!compilation.IsSymbolAccessibleWithin(nestedCtor, rootTypeSymbol))
         {
            return false;
         }

         if (HasSetsRequiredMembersAttribute(nestedCtor))
         {
            return true;
         }

         return !HasUnsatisfiedRequiredMembersForInitializer(nestedSymbol, nestedProps);
      }

      var hasAccessibleParameterlessCtor = false;
      var constructors = nestedSymbol.InstanceConstructors;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.Parameters.Length == 0 && compilation.IsSymbolAccessibleWithin(ctor, rootTypeSymbol))
         {
            hasAccessibleParameterlessCtor = true;
            break;
         }
      }

      if (!hasAccessibleParameterlessCtor)
      {
         return false;
      }

      return !HasUnsatisfiedRequiredMembersForInitializer(nestedSymbol, nestedProps);
   }

   private static bool HasUnsatisfiedRequiredMembersForInitializer(
      INamedTypeSymbol typeSymbol,
      SequenceArray<AuditPropertySpec> properties)
   {
      var props = properties.Array;

      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object;
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is IFieldSymbol { IsStatic: false, IsRequired: true })
            {
               return true;
            }

            if (members[i] is IPropertySymbol { IsStatic: false, IsRequired: true } reqProp)
            {
               var foundSettable = false;

               for (var j = 0; j < props.Length; j++)
               {
                  if (props[j].HasSetter && string.Equals(props[j].Name, reqProp.Name, StringComparison.Ordinal))
                  {
                     foundSettable = true;
                     break;
                  }
               }

               if (!foundSettable)
               {
                  return true;
               }
            }
         }
      }

      return false;
   }

   private static SequenceArray<AuditConstructorParameterSpec> ExtractConstructorParameters(
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      SequenceArray<AuditPropertySpec> properties,
      out bool hasAccessiblePublicConstructor)
   {
      hasAccessiblePublicConstructor = false;
      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, typeSymbol);

      if (primaryCtor is null || primaryCtor.Parameters.Length == 0)
      {
         return [];
      }

      if (primaryCtor.DeclaredAccessibility != Accessibility.Public)
      {
         return [];
      }

      var props = properties.Array;
      var parameters = primaryCtor.Parameters;
      var specs = new AuditConstructorParameterSpec[parameters.Length];
      var sawOptional = false;

      for (var i = 0; i < parameters.Length; i++)
      {
         var parameter = parameters[i];

         if (parameter.RefKind != RefKind.None || (sawOptional && parameter.IsParams))
         {
            return [];
         }

         if (parameter.HasExplicitDefaultValue)
         {
            sawOptional = true;
         }

         var isScopeParam = false;

         for (var j = 0; j < props.Length; j++)
         {
            if (string.Equals(props[j].Name, parameter.Name, StringComparison.OrdinalIgnoreCase))
            {
               isScopeParam = props[j].IsScope;
               break;
            }
         }

         specs[i] = new AuditConstructorParameterSpec(
            parameter.Name,
            parameter.Type.ToDisplayString(NullableFullyQualifiedFormat),
            BuildCanonicalClrSignature(parameter.Type),
            GetFriendlyTypeShortName(parameter.Type),
            parameter.HasExplicitDefaultValue,
            parameter.HasExplicitDefaultValue ? FormatDefaultLiteral(parameter) : null,
            isScopeParam,
            IsTypeEffectivelyPublic(parameter.Type));
      }

      hasAccessiblePublicConstructor = true;
      return new SequenceArray<AuditConstructorParameterSpec>(specs);
   }

   private static string BuildCanonicalClrSignature(ITypeSymbol type)
   {
      if (type.TypeKind == TypeKind.Dynamic)
      {
         return "object";
      }

      if (type is IArrayTypeSymbol array)
      {
         return BuildCanonicalClrSignature(array.ElementType) + (array.Rank == 1 ? "[]" : $"[{new string(',', array.Rank - 1)}]");
      }

      if (type is INamedTypeSymbol named)
      {
         if (named.IsTupleType && named.TupleUnderlyingType is not null)
         {
            return BuildCanonicalClrSignature(named.TupleUnderlyingType);
         }

         if (named.IsGenericType)
         {
            var args = named.TypeArguments;
            var argStrings = new string[args.Length];

            for (var i = 0; i < args.Length; i++)
            {
               argStrings[i] = BuildCanonicalClrSignature(args[i]);
            }

            var original = named.OriginalDefinition.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            var genericIdx = original.IndexOf('<');
            var baseName = genericIdx >= 0 ? original.Substring(0, genericIdx) : original;

            return $"{baseName}<{string.Join(", ", argStrings)}>";
         }
      }

      return type.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
   }

   private static void ValidateRoleUniqueness<TSpec>(
      DiagnosticBuilder<TSpec> builder,
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      string attributeName,
      string shortName)
      where TSpec : new()
   {
      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, typeSymbol);
      var seenNames = new HashSet<string>(StringComparer.Ordinal);
      var count = 0;
      Location? secondLocation = null;

      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object && !IsSystemNamespace(current.ContainingNamespace);
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is not IPropertySymbol prop
               || prop.IsStatic
               || prop.IsIndexer
               || prop.GetMethod is null
               || prop.Name == "EqualityContract"
               || prop.ExplicitInterfaceImplementations.Length > 0
               || !compilation.IsSymbolAccessibleWithin(prop.GetMethod, typeSymbol))
            {
               continue;
            }

            if (!seenNames.Add(prop.Name))
            {
               continue;
            }

            if (HasMemberAttribute(prop, typeSymbol, primaryCtor, attributeName))
            {
               count++;

               if (count == 2)
               {
                  secondLocation = prop.Locations.Length > 0 && prop.Locations[0].IsInSource ? prop.Locations[0] : null;
               }
            }
         }
      }

      if (count > 1)
      {
         var fallback = typeSymbol.Locations.Length > 0 ? typeSymbol.Locations[0] : Location.None;
         builder.Add(MultipleRoleMarkersId, secondLocation ?? fallback, typeSymbol.Name, shortName);
      }
   }

   private static void ValidateConflictingProtections<TSpec>(
      DiagnosticBuilder<TSpec> builder,
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol,
      int depth,
      HashSet<ISymbol?> visited)
      where TSpec : new()
   {
      if (depth > 3 || !visited.Add(typeSymbol))
      {
         return;
      }

      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, rootTypeSymbol);
      var fallback = typeSymbol.Locations.Length > 0 ? typeSymbol.Locations[0] : Location.None;
      var seenNames = new HashSet<string>(StringComparer.Ordinal);

      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object && !IsSystemNamespace(current.ContainingNamespace);
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is not IPropertySymbol prop
               || prop.IsStatic
               || prop.IsIndexer
               || prop.GetMethod is null
               || prop.Name == "EqualityContract"
               || prop.ExplicitInterfaceImplementations.Length > 0
               || !compilation.IsSymbolAccessibleWithin(prop.GetMethod, rootTypeSymbol))
            {
               continue;
            }

            if (!seenNames.Add(prop.Name))
            {
               continue;
            }

            var count = 0;

            if (HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditRedactAttributeName)) count++;
            if (HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditHashAttributeName)) count++;
            if (HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditPersonalDataAttributeName)) count++;

            if (count > 1)
            {
               var location = prop.Locations.Length > 0 && prop.Locations[0].IsInSource ? prop.Locations[0] : fallback;
               builder.Add(ConflictingProtectionAttributesId, location, prop.Name, typeSymbol.Name);
            }

            if (HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditIgnoreAttributeName))
            {
               continue;
            }

            var nested = TryGetNestedDtoType(prop.Type);

            if (nested is not null)
            {
               ValidateConflictingProtections(builder, nested, compilation, rootTypeSymbol, depth + 1, visited);
            }
         }
      }
   }

   private static void ValidateSensitiveProperties<TSpec>(
      DiagnosticBuilder<TSpec> builder,
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol,
      int depth,
      HashSet<ISymbol?> visited)
      where TSpec : new()
   {
      if (depth > 2 || !visited.Add(typeSymbol))
      {
         return;
      }

      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, rootTypeSymbol);
      var fallback = typeSymbol.Locations.Length > 0 ? typeSymbol.Locations[0] : Location.None;
      var seenNames = new HashSet<string>(StringComparer.Ordinal);

      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object && !IsSystemNamespace(current.ContainingNamespace);
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is not IPropertySymbol prop
               || prop.IsStatic
               || prop.IsIndexer
               || prop.GetMethod is null
               || prop.Name == "EqualityContract"
               || prop.ExplicitInterfaceImplementations.Length > 0
               || !compilation.IsSymbolAccessibleWithin(prop.GetMethod, rootTypeSymbol))
            {
               continue;
            }

            if (!seenNames.Add(prop.Name))
            {
               continue;
            }

            var isProtected =
               HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditRedactAttributeName)
               || HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditHashAttributeName)
               || HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditPersonalDataAttributeName)
               || HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditIgnoreAttributeName)
               || HasMemberAttribute(prop, typeSymbol, primaryCtor, AuditAllowPlaintextAttributeName);

            if (isProtected)
            {
               continue;
            }

            var propType = UnwrapNullableType(prop.Type);
            var isStringOrIp = propType.SpecialType == SpecialType.System_String
               || propType.ToDisplayString() == "System.Net.IPAddress";

            if (isStringOrIp)
            {
               var token = MatchSensitiveToken(prop.Name);

               if (token is not null)
               {
                  var location = prop.Locations.Length > 0 && prop.Locations[0].IsInSource ? prop.Locations[0] : fallback;
                  builder.Add(UnprotectedSensitivePropertyId, location, prop.Name, typeSymbol.Name, token);
               }
            }
            else
            {
               var nested = TryGetNestedDtoType(prop.Type);

               if (nested is not null)
               {
                  ValidateSensitiveProperties(builder, nested, compilation, rootTypeSymbol, depth + 1, visited);
               }
            }
         }
      }
   }

   private static ITypeSymbol UnwrapNullableType(ITypeSymbol type)
      => type is INamedTypeSymbol
         {
            OriginalDefinition.SpecialType: SpecialType.System_Nullable_T,
            TypeArguments.Length: 1
         } nullableType
         ? nullableType.TypeArguments[0]
         : type;

   private static bool ImplementsFormattable(ITypeSymbol type)
   {
      if (type.Name == "IFormattable"
         && type.ContainingNamespace is { Name: "System", ContainingNamespace.IsGlobalNamespace: true })
      {
         return true;
      }

      var interfaces = type.AllInterfaces;

      for (var i = 0; i < interfaces.Length; i++)
      {
         var iface = interfaces[i];

         if (iface.Name == "IFormattable"
            && iface.ContainingNamespace is { Name: "System", ContainingNamespace.IsGlobalNamespace: true })
         {
            return true;
         }
      }

      return false;
   }

   private static bool ImplementsSelfParsable(ITypeSymbol type)
   {
      var interfaces = type.AllInterfaces;

      for (var i = 0; i < interfaces.Length; i++)
      {
         var iface = interfaces[i];

         if (iface.Name == "IParsable"
            && iface.ContainingNamespace is { Name: "System", ContainingNamespace.IsGlobalNamespace: true }
            && iface.TypeArguments.Length == 1
            && SymbolEqualityComparer.Default.Equals(iface.TypeArguments[0], type))
         {
            return true;
         }
      }

      return false;
   }

   private static INamedTypeSymbol? TryGetNestedDtoType(ITypeSymbol type)
   {
      var unwrapped = UnwrapNullableType(type);

      if (unwrapped is IArrayTypeSymbol { Rank: 1 } arraySymbol)
      {
         unwrapped = UnwrapNullableType(arraySymbol.ElementType);
      }
      else if (unwrapped is INamedTypeSymbol { IsGenericType: true } genericSymbol)
      {
         var originalName = genericSymbol.OriginalDefinition.ToDisplayString();

         if (originalName is "System.Collections.Generic.List<T>"
            or "System.Collections.Generic.IReadOnlyList<T>"
            or "System.Collections.Generic.IList<T>"
            or "System.Collections.Generic.ICollection<T>"
            or "System.Collections.Generic.IReadOnlyCollection<T>"
            or "System.Collections.Generic.IEnumerable<T>"
            or "System.Collections.Generic.HashSet<T>")
         {
            unwrapped = UnwrapNullableType(genericSymbol.TypeArguments[0]);
         }
         else if ((originalName is "System.Collections.Generic.Dictionary<TKey, TValue>"
               or "System.Collections.Generic.IDictionary<TKey, TValue>"
               or "System.Collections.Generic.IReadOnlyDictionary<TKey, TValue>")
            && genericSymbol.TypeArguments[0].SpecialType == SpecialType.System_String)
         {
            unwrapped = UnwrapNullableType(genericSymbol.TypeArguments[1]);
         }
      }

      if (unwrapped is INamedTypeSymbol nested
         && nested.TypeKind is TypeKind.Class or TypeKind.Struct
         && !IsSystemNamespace(nested.ContainingNamespace)
         && !ImplementsSelfParsable(nested))
      {
         return nested;
      }

      return null;
   }

   private static bool HasUnsatisfiedRequiredMembers(INamedTypeSymbol typeSymbol, Compilation compilation)
   {
      var primaryCtor = FindPrimaryConstructor(typeSymbol, compilation, typeSymbol);

      if (primaryCtor is null || HasSetsRequiredMembersAttribute(primaryCtor))
      {
         return false;
      }

      return HasRequiredMembers(typeSymbol);
   }

   private static bool HasRequiredMembers(INamedTypeSymbol typeSymbol)
   {
      for (var current = typeSymbol;
         current is not null && current.SpecialType != SpecialType.System_Object;
         current = current.BaseType)
      {
         var members = current.GetMembers();

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is IPropertySymbol { IsStatic: false, IsRequired: true }
               || members[i] is IFieldSymbol { IsStatic: false, IsRequired: true })
            {
               return true;
            }
         }
      }

      return false;
   }

   private static bool HasSetsRequiredMembersAttribute(IMethodSymbol ctor)
   {
      var attributes = ctor.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         var attrClass = attributes[i].AttributeClass;

         if (attrClass is
            {
               Name: "SetsRequiredMembersAttribute",
               ContainingNamespace:
               {
                  Name: "CodeAnalysis",
                  ContainingNamespace:
                  {
                     Name: "Diagnostics",
                     ContainingNamespace:
                     {
                        Name: "System",
                        ContainingNamespace.IsGlobalNamespace: true
                     }
                  }
               }
            })
         {
            return true;
         }
      }

      return false;
   }

   private static string? MatchSensitiveToken(string propertyName)
   {
      var lower = propertyName.ToLowerInvariant();

      for (var i = 0; i < SensitiveNameTokens.Length; i++)
      {
         if (lower.Contains(SensitiveNameTokens[i]))
         {
            return SensitiveNameTokens[i];
         }
      }

      return null;
   }

   private static IMethodSymbol? FindPrimaryConstructor(
      INamedTypeSymbol typeSymbol,
      Compilation compilation,
      INamedTypeSymbol rootTypeSymbol)
   {
      var constructors = typeSymbol.InstanceConstructors;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.IsImplicitlyDeclared
            || !compilation.IsSymbolAccessibleWithin(ctor, rootTypeSymbol)
            || HasRefOrOutParameter(ctor))
         {
            continue;
         }

         var refs = ctor.DeclaringSyntaxReferences;

         for (var j = 0; j < refs.Length; j++)
         {
            if (refs[j].GetSyntax() is TypeDeclarationSyntax)
            {
               return ctor;
            }
         }
      }

      var hasAccessibleParameterlessCtor = false;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.Parameters.Length == 0
            && compilation.IsSymbolAccessibleWithin(ctor, rootTypeSymbol)
            && !(typeSymbol.IsValueType && ctor.IsImplicitlyDeclared))
         {
            hasAccessibleParameterlessCtor = true;
            break;
         }
      }

      if (hasAccessibleParameterlessCtor)
      {
         return null;
      }

      IMethodSymbol? bestCtor = null;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.Parameters.Length > 0
            && !ctor.IsImplicitlyDeclared
            && compilation.IsSymbolAccessibleWithin(ctor, rootTypeSymbol)
            && !HasRefOrOutParameter(ctor)
            && !(ctor.Parameters.Length == 1 && SymbolEqualityComparer.Default.Equals(ctor.Parameters[0].Type, typeSymbol))
            && (bestCtor is null || ctor.Parameters.Length > bestCtor.Parameters.Length))
         {
            bestCtor = ctor;
         }
      }

      return bestCtor;
   }

   private static bool HasRefOrOutParameter(IMethodSymbol ctor)
   {
      var parameters = ctor.Parameters;

      for (var i = 0; i < parameters.Length; i++)
      {
         if (parameters[i].RefKind is RefKind.Ref or RefKind.Out)
         {
            return true;
         }
      }

      return false;
   }

   private static bool ValidateSupportedTypeShape<TSpec>(
      DiagnosticBuilder<TSpec> builder,
      INamedTypeSymbol typeSymbol,
      Location typeLocation,
      bool requireAssemblyAccessibility)
      where TSpec : new()
   {
      if (typeSymbol.TypeKind == TypeKind.Interface)
      {
         builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "interfaces are not supported");
         return false;
      }

      if (typeSymbol.IsStatic)
      {
         builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "static types are not supported");
         return false;
      }

      if (typeSymbol.IsAbstract)
      {
         builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "abstract types are not supported");
         return false;
      }

      if (typeSymbol.IsRefLikeType)
      {
         builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "ref struct types are not supported");
         return false;
      }

      for (var current = typeSymbol; current is not null; current = current.ContainingType)
      {
         if (current.IsGenericType)
         {
            builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "generic types and types nested inside generic containers are not supported");
            return false;
         }

         if (current.IsFileLocal)
         {
            builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "file-local types are not supported");
            return false;
         }

         if (requireAssemblyAccessibility
            && current.DeclaredAccessibility is not (Accessibility.Public or Accessibility.Internal or Accessibility.ProtectedOrInternal))
         {
            builder.Add(UnsupportedAuditTypeShapeId, typeLocation, typeSymbol.Name, "type and all containing types must be at least internal");
            return false;
         }
      }

      return true;
   }

   private static bool IsDeclaredPartialChain(INamedTypeSymbol typeSymbol, out INamedTypeSymbol nonPartialType)
   {
      for (var current = typeSymbol; current is not null; current = current.ContainingType)
      {
         if (!IsDeclaredPartial(current))
         {
            nonPartialType = current;
            return false;
         }
      }

      nonPartialType = typeSymbol;
      return true;
   }

   private static bool IsDeclaredPartial(INamedTypeSymbol typeSymbol)
   {
      var refs = typeSymbol.DeclaringSyntaxReferences;

      for (var i = 0; i < refs.Length; i++)
      {
         if (refs[i].GetSyntax() is TypeDeclarationSyntax declaration)
         {
            var modifiers = declaration.Modifiers;

            for (var j = 0; j < modifiers.Count; j++)
            {
               if (modifiers[j].IsKind(SyntaxKind.PartialKeyword))
               {
                  return true;
               }
            }
         }
      }

      return false;
   }

   private static AuditTypeHeaderSpec BuildTypeHeader(INamedTypeSymbol typeSymbol, Compilation compilation)
   {
      var ns = typeSymbol.ContainingNamespace.IsGlobalNamespace
         ? null
         : typeSymbol.ContainingNamespace.ToDisplayString();

      var containers = new List<AuditTypeContainerSpec>();
      var current = typeSymbol.ContainingType;

      while (current is not null)
      {
         containers.Add(new AuditTypeContainerSpec(GetDeclarationKeyword(current), current.Name));
         current = current.ContainingType;
      }

      containers.Reverse();

      var hintParts = new List<string>(containers.Count + 2);
      var needsHashSuffix = HasCaseInsensitiveNameCollision(typeSymbol, compilation);

      if (ns is not null)
      {
         if (ns.IndexOf('_') >= 0 || ns.IndexOf('@') >= 0)
         {
            needsHashSuffix = true;
         }

         hintParts.Add(ns.Replace("@", string.Empty));
      }

      for (var i = 0; i < containers.Count; i++)
      {
         var containerName = containers[i].Name;

         if (containerName.IndexOf('_') >= 0 || containerName.IndexOf('@') >= 0)
         {
            needsHashSuffix = true;
         }

         hintParts.Add(containerName.Replace("@", string.Empty));
      }

      if (typeSymbol.Name.IndexOf('_') >= 0 || typeSymbol.Name.IndexOf('@') >= 0)
      {
         needsHashSuffix = true;
      }

      hintParts.Add(typeSymbol.Name.Replace("@", string.Empty));

      var hintName = string.Join("_", hintParts);

      if (needsHashSuffix)
      {
         var canonical = BuildCanonicalMetadataKey(ns, containers, typeSymbol.Name);
         hintName = $"{hintName}_{ComputeFnv1a32(canonical).ToString("x8", CultureInfo.InvariantCulture)}";
      }

      return new AuditTypeHeaderSpec(
         ns,
         new SequenceArray<AuditTypeContainerSpec>(containers.ToArray()),
         GetDeclarationKeyword(typeSymbol),
         typeSymbol.Name,
         hintName,
         typeSymbol.IsValueType);
   }

   private static bool HasCaseInsensitiveNameCollision(INamedTypeSymbol typeSymbol, Compilation compilation)
   {
      if (!typeSymbol.ContainingNamespace.IsGlobalNamespace)
      {
         var nsSegments = new List<INamespaceSymbol>();

         for (var ns = typeSymbol.ContainingNamespace; ns is not null && !ns.IsGlobalNamespace; ns = ns.ContainingNamespace)
         {
            nsSegments.Add(ns);
         }

         for (var i = 0; i < nsSegments.Count; i++)
         {
            var seg = nsSegments[i];
            var parentNs = seg.ContainingNamespace ?? compilation.GlobalNamespace;
            var matches = 0;

            foreach (var sibling in parentNs.GetNamespaceMembers())
            {
               if (string.Equals(sibling.Name, seg.Name, StringComparison.OrdinalIgnoreCase))
               {
                  matches++;

                  if (matches > 1)
                  {
                     return true;
                  }
               }
            }
         }
      }

      for (var current = typeSymbol; current is not null; current = current.ContainingType)
      {
         var siblings = current.ContainingType is not null
            ? current.ContainingType.GetTypeMembers()
            : current.ContainingNamespace.GetTypeMembers();

         var matches = 0;

         for (var i = 0; i < siblings.Length; i++)
         {
            if (string.Equals(siblings[i].Name, current.Name, StringComparison.OrdinalIgnoreCase))
            {
               matches++;

               if (matches > 1)
               {
                  return true;
               }
            }
         }
      }

      return false;
   }

   private static string BuildCanonicalMetadataKey(
      string? ns,
      List<AuditTypeContainerSpec> containers,
      string typeName)
   {
      var parts = new string[containers.Count + 2];
      parts[0] = ns ?? string.Empty;

      for (var i = 0; i < containers.Count; i++)
      {
         parts[i + 1] = containers[i].Name;
      }

      parts[containers.Count + 1] = typeName;
      return string.Join("|", parts);
   }

   private static uint ComputeFnv1a32(string text)
   {
      const uint OffsetBasis = 2166136261u;
      const uint Prime = 16777619u;

      var hash = OffsetBasis;

      for (var i = 0; i < text.Length; i++)
      {
         hash ^= text[i];
         hash *= Prime;
      }

      return hash;
   }

   private static bool IsSystemNamespace(INamespaceSymbol? ns)
   {
      if (ns is null || ns.IsGlobalNamespace)
      {
         return false;
      }

      var name = ns.ToDisplayString();
      return string.Equals(name, "System", StringComparison.Ordinal)
         || name.StartsWith("System.", StringComparison.Ordinal);
   }

   private static string GetFriendlyTypeShortName(ITypeSymbol type)
   {
      if (type is INamedTypeSymbol { OriginalDefinition.SpecialType: SpecialType.System_Nullable_T } nullable)
      {
         return "Nullable" + GetFriendlyTypeShortName(nullable.TypeArguments[0]);
      }

      if (type is IArrayTypeSymbol array)
      {
         return GetFriendlyTypeShortName(array.ElementType) + "Array";
      }

      if (type is INamedTypeSymbol { IsGenericType: true } generic)
      {
         var argNames = new string[generic.TypeArguments.Length];

         for (var i = 0; i < argNames.Length; i++)
         {
            argNames[i] = GetFriendlyTypeShortName(generic.TypeArguments[i]);
         }

         return $"{generic.Name}_{string.Join("_", argNames)}";
      }

      return type.Name;
   }

   private static string GetDeclarationKeyword(INamedTypeSymbol typeSymbol)
   {
      if (typeSymbol.IsRecord)
      {
         return typeSymbol.IsValueType
            ? (typeSymbol.IsReadOnly ? "readonly partial record struct" : "partial record struct")
            : "partial record class";
      }

      if (typeSymbol.IsValueType)
      {
         return typeSymbol.IsReadOnly ? "readonly partial struct" : "partial struct";
      }

      return "partial class";
   }

   private static string FormatDefaultLiteral(IParameterSymbol parameter)
   {
      var value = parameter.ExplicitDefaultValue;

      if (value is null)
      {
         return "default";
      }

      var isNullable = parameter.Type is INamedTypeSymbol { OriginalDefinition.SpecialType: SpecialType.System_Nullable_T };
      var targetType = isNullable ? ((INamedTypeSymbol)parameter.Type).TypeArguments[0] : parameter.Type;

      if (targetType.TypeKind == TypeKind.Enum)
      {
         var fqn = targetType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
         var raw = value is ulong ulongEnum
            ? ulongEnum.ToString(CultureInfo.InvariantCulture)
            : Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);

         return raw.StartsWith("-", StringComparison.Ordinal)
            ? $"({fqn})({raw})"
            : $"({fqn}){raw}";
      }

      return value switch
      {
         bool b => b ? "true" : "false",
         string s => AuditCodeFormattingHelper.FormatLiteral(s),
         char c => SymbolDisplay.FormatLiteral(c, quote: true),
         float f when float.IsNaN(f) => "float.NaN",
         float f when float.IsPositiveInfinity(f) => "float.PositiveInfinity",
         float f when float.IsNegativeInfinity(f) => "float.NegativeInfinity",
         float f => f.ToString("R", CultureInfo.InvariantCulture) + "f",
         double d when double.IsNaN(d) => "double.NaN",
         double d when double.IsPositiveInfinity(d) => "double.PositiveInfinity",
         double d when double.IsNegativeInfinity(d) => "double.NegativeInfinity",
         double d => d.ToString("R", CultureInfo.InvariantCulture) + "d",
         decimal dec => dec.ToString(CultureInfo.InvariantCulture) + "m",
         long l => l.ToString(CultureInfo.InvariantCulture) + "L",
         ulong ul => ul.ToString(CultureInfo.InvariantCulture) + "UL",
         uint ui => ui.ToString(CultureInfo.InvariantCulture) + "U",
         _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? "default"
      };
   }

   private static bool IsTypeEffectivelyPublic(ITypeSymbol type)
   {
      if (type is IPointerTypeSymbol or IFunctionPointerTypeSymbol)
      {
         return false;
      }

      if (type is IArrayTypeSymbol array)
      {
         return IsTypeEffectivelyPublic(array.ElementType);
      }

      if (type is INamedTypeSymbol named)
      {
         var current = named;

         while (current is not null)
         {
            if (current.DeclaredAccessibility != Accessibility.Public)
            {
               return false;
            }

            var typeArgs = current.TypeArguments;

            for (var i = 0; i < typeArgs.Length; i++)
            {
               if (!IsTypeEffectivelyPublic(typeArgs[i]))
               {
                  return false;
               }
            }

            current = current.ContainingType;
         }
      }

      return true;
   }

   private static bool AllParameterTypesPublic(SequenceArray<AuditConstructorParameterSpec> parameters)
   {
      var items = parameters.Array;

      for (var i = 0; i < items.Length; i++)
      {
         if (!items[i].TypeIsPublic)
         {
            return false;
         }
      }

      return true;
   }
}
