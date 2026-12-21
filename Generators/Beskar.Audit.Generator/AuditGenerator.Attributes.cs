using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Audit.Generator;

public sealed partial class AuditGenerator
{
   private const string AttributeNamespace = "Beskar.Audit.Contracts.Attributes";

   private const string AuditEventAttributeName = "AuditEventAttribute";
   private const string AuditDiffAttributeName = "AuditDiffAttribute";
   private const string AuditTemplateAttributeName = "AuditTemplateAttribute";
   private const string AuditEventTemplateAttributeName = "AuditEventTemplateAttribute";
   private const string AuditSupportedLanguagesAttributeName = "AuditSupportedLanguagesAttribute";
   private const string AuditScopeAttributeName = "AuditScopeAttribute";
   private const string AuditActorAttributeName = "AuditActorAttribute";
   private const string AuditTargetAttributeName = "AuditTargetAttribute";
   private const string AuditSubjectAttributeName = "AuditSubjectAttribute";
   private const string AuditEntityAttributeName = "AuditEntityAttribute";
   private const string AuditRedactAttributeName = "AuditRedactAttribute";
   private const string AuditHashAttributeName = "AuditHashAttribute";
   private const string AuditPersonalDataAttributeName = "AuditPersonalDataAttribute";
   private const string AuditAllowPlaintextAttributeName = "AuditAllowPlaintextAttribute";
   private const string AuditIgnoreAttributeName = "AuditIgnoreAttribute";
   private const string AuditPropertyNameAttributeName = "AuditPropertyNameAttribute";

   private const string AuditEventAttributeFullName = $"{AttributeNamespace}.{AuditEventAttributeName}";
   private const string AuditDiffAttributeFullName = $"{AttributeNamespace}.{AuditDiffAttributeName}";

   private static bool IsAuditAttribute(AttributeData attribute, string attributeName)
   {
      return attribute.AttributeClass?.Name == attributeName
         && IsInContractsAttributesNamespace(attribute.AttributeClass);
   }

   private static bool IsInContractsAttributesNamespace(INamedTypeSymbol? symbol)
   {
      return symbol is
      {
         ContainingNamespace:
         {
            Name: "Attributes",
            ContainingNamespace:
            {
               Name: "Contracts",
               ContainingNamespace:
               {
                  Name: "Audit",
                  ContainingNamespace:
                  {
                     Name: "Beskar",
                     ContainingNamespace.IsGlobalNamespace: true
                  }
               }
            }
         }
      };
   }

   private static AttributeData? FindAttribute(ImmutableArray<AttributeData> attributes, string attributeName)
   {
      for (var i = 0; i < attributes.Length; i++)
      {
         if (IsAuditAttribute(attributes[i], attributeName))
         {
            return attributes[i];
         }
      }

      return null;
   }

   private static bool HasMemberAttribute(
      IPropertySymbol property,
      INamedTypeSymbol targetType,
      IMethodSymbol? targetPrimaryConstructor,
      string attributeName)
      => FindMemberAttribute(property, targetType, targetPrimaryConstructor, attributeName) is not null;

   private static AttributeData? FindMemberAttribute(
      IPropertySymbol property,
      INamedTypeSymbol targetType,
      IMethodSymbol? targetPrimaryConstructor,
      string attributeName)
   {
      for (var currentProp = property; currentProp is not null; currentProp = currentProp.OverriddenProperty)
      {
         var found = FindAttribute(currentProp.GetAttributes(), attributeName);

         if (found is not null)
         {
            return found;
         }
      }

      if (targetPrimaryConstructor is not null)
      {
         var foundOnTargetCtor = FindConstructorParameterAttribute(targetPrimaryConstructor, property.Name, attributeName);

         if (foundOnTargetCtor is not null)
         {
            return foundOnTargetCtor;
         }
      }

      for (var current = targetType.BaseType;
         current is not null && current.SpecialType != SpecialType.System_Object && !IsSystemNamespace(current.ContainingNamespace);
         current = current.BaseType)
      {
         var baseCtor = FindConstructorForAttributeLookup(current);

         if (baseCtor is null)
         {
            continue;
         }

         var foundOnBaseCtor = FindConstructorParameterAttribute(baseCtor, property.Name, attributeName);

         if (foundOnBaseCtor is not null)
         {
            return foundOnBaseCtor;
         }
      }

      return null;
   }

   private static AttributeData? FindConstructorParameterAttribute(
      IMethodSymbol constructor,
      string propertyName,
      string attributeName)
   {
      var parameters = constructor.Parameters;

      for (var i = 0; i < parameters.Length; i++)
      {
         if (string.Equals(parameters[i].Name, propertyName, StringComparison.OrdinalIgnoreCase))
         {
            return FindAttribute(parameters[i].GetAttributes(), attributeName);
         }
      }

      return null;
   }

   private static IMethodSymbol? FindConstructorForAttributeLookup(INamedTypeSymbol typeSymbol)
   {
      var constructors = typeSymbol.InstanceConstructors;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.IsImplicitlyDeclared)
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

      IMethodSymbol? bestCtor = null;

      for (var i = 0; i < constructors.Length; i++)
      {
         var ctor = constructors[i];

         if (ctor.Parameters.Length > 0
            && !ctor.IsImplicitlyDeclared
            && !(ctor.Parameters.Length == 1 && SymbolEqualityComparer.Default.Equals(ctor.Parameters[0].Type, typeSymbol))
            && (bestCtor is null || ctor.Parameters.Length > bestCtor.Parameters.Length))
         {
            bestCtor = ctor;
         }
      }

      return bestCtor;
   }
}
