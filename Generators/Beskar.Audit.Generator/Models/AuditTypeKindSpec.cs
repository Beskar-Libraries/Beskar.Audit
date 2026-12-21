using Beskar.Audit.Generator.Helpers.Memory;

namespace Beskar.Audit.Generator.Models;

internal sealed record AuditTypeKindSpec(
   AuditPropertyTypeKind Kind,
   bool IsNullableValue,
   bool IsReferenceType,
   string UnderlyingFqn,
   bool IsFormattable,
   AuditTypeKindSpec? ElementKind,
   string? ElementTypeFqn,
   SequenceArray<AuditPropertySpec> NestedProperties,
   bool NestedHasPositionalConstructor,
   SequenceArray<string> NestedConstructorParameterNames,
   bool NestedCanConstruct = true)
{
   public static AuditTypeKindSpec Simple(
      AuditPropertyTypeKind kind,
      bool isNullableValue,
      bool isReferenceType,
      string underlyingFqn,
      bool isFormattable = false)
      => new(
         kind,
         isNullableValue,
         isReferenceType,
         underlyingFqn,
         isFormattable,
         ElementKind: null,
         ElementTypeFqn: null,
         NestedProperties: [],
         NestedHasPositionalConstructor: false,
         NestedConstructorParameterNames: [],
         NestedCanConstruct: true);
}
