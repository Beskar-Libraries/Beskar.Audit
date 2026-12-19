using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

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
      IMethodSymbol? primaryConstructor,
      string attributeName)
      => FindMemberAttribute(property, primaryConstructor, attributeName) is not null;

   private static AttributeData? FindMemberAttribute(
      IPropertySymbol property,
      IMethodSymbol? primaryConstructor,
      string attributeName)
   {
      var found = FindAttribute(property.GetAttributes(), attributeName);

      if (found is not null)
      {
         return found;
      }

      if (primaryConstructor is not null)
      {
         var parameters = primaryConstructor.Parameters;

         for (var i = 0; i < parameters.Length; i++)
         {
            if (string.Equals(parameters[i].Name, property.Name, StringComparison.OrdinalIgnoreCase))
            {
               return FindAttribute(parameters[i].GetAttributes(), attributeName);
            }
         }
      }

      return null;
   }
}
