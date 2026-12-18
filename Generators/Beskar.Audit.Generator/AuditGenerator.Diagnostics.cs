using Microsoft.CodeAnalysis;

namespace Beskar.Audit.Generator;

public sealed partial class AuditGenerator
{
   public const string DuplicateEventCodeId = "BA0001";
   public const string AuditEventMustBePartialId = "BA0002";
   public const string AuditDiffMustBePartialId = "BA0003";
   public const string MultipleRoleMarkersId = "BA0004";
   public const string ConflictingProtectionAttributesId = "BA0005";
   public const string EmptyEventCodeId = "BA0006";
   public const string UnprotectedSensitivePropertyId = "BA0007";
   public const string MissingAuditTranslationId = "BA0008";
   public const string UnknownTemplatePlaceholderId = "BA0009";
   public const string DuplicateAuditTemplateLanguageId = "BA0010";
   public const string MissingRequiredAuditTranslationId = "BA0011";
   public const string UnsupportedAuditTypeShapeId = "BA0012";

   private static readonly DiagnosticDescriptor DuplicateEventCodeRule = new(
      id: DuplicateEventCodeId,
      title: "Duplicate Beskar.Audit EventCode",
      messageFormat: "Audit event code '{0}' is declared more than once (also on '{1}'). Event codes must be unique.",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor AuditEventMustBePartialRule = new(
      id: AuditEventMustBePartialId,
      title: "[AuditEvent] type must be partial",
      messageFormat: "Type '{0}' is marked with [AuditEvent] and must be declared 'partial' so Beskar.Audit can generate its serializer and metadata",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor AuditDiffMustBePartialRule = new(
      id: AuditDiffMustBePartialId,
      title: "[AuditDiff] type must be partial",
      messageFormat: "Type '{0}' is marked with [AuditDiff] and must be declared 'partial' so Beskar.Audit can generate its diff writer",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor MultipleRoleMarkersRule = new(
      id: MultipleRoleMarkersId,
      title: "Multiple members carry the same audit role attribute",
      messageFormat: "Type '{0}' marks multiple members with [{1}]. At most one member may carry [{1}].",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor ConflictingProtectionRule = new(
      id: ConflictingProtectionAttributesId,
      title: "Conflicting audit data-protection attributes",
      messageFormat: "Property '{0}' on '{1}' combines more than one of [AuditRedact], [AuditHash], and [AuditPersonalData]",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor EmptyEventCodeRule = new(
      id: EmptyEventCodeId,
      title: "Empty Beskar.Audit EventCode",
      messageFormat: "Type '{0}' specifies an empty or whitespace audit EventCode",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor UnprotectedSensitivePropertyRule = new(
      id: UnprotectedSensitivePropertyId,
      title: "Potentially sensitive property is stored in plaintext",
      messageFormat: "Property '{0}' on '{1}' looks like PII or a secret (matched '{2}') but lacks [AuditRedact], [AuditHash], [AuditPersonalData], [AuditIgnore], or [AuditAllowPlaintext]",
      category: "Beskar.Audit.Security",
      defaultSeverity: DiagnosticSeverity.Warning,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor MissingAuditTranslationRule = new(
      id: MissingAuditTranslationId,
      title: "Missing audit event translation",
      messageFormat: "Audit event '{0}' ('{1}') is missing a localized [AuditTemplate] for declared language '{2}'",
      category: "Beskar.Audit.Localization",
      defaultSeverity: DiagnosticSeverity.Warning,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor UnknownTemplatePlaceholderRule = new(
      id: UnknownTemplatePlaceholderId,
      title: "Unknown audit template placeholder",
      messageFormat: "Template placeholder '{{{0}}}' on '{1}' (language '{2}') does not match any non-ignored property",
      category: "Beskar.Audit.Localization",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor DuplicateAuditTemplateLanguageRule = new(
      id: DuplicateAuditTemplateLanguageId,
      title: "Duplicate audit template language",
      messageFormat: "Audit event '{0}' declares more than one template for language '{1}'",
      category: "Beskar.Audit.Localization",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor MissingRequiredAuditTranslationRule = new(
      id: MissingRequiredAuditTranslationId,
      title: "Missing required audit event translation",
      messageFormat: "Audit event '{0}' ('{1}') is missing a required localized [AuditTemplate] for declared language '{2}'",
      category: "Beskar.Audit.Localization",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly DiagnosticDescriptor UnsupportedAuditTypeShapeRule = new(
      id: UnsupportedAuditTypeShapeId,
      title: "Unsupported audit type declaration",
      messageFormat: "Type '{0}' cannot be used with Beskar.Audit source generation: {1}",
      category: "Beskar.Audit",
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly Dictionary<string, DiagnosticDescriptor> Diagnostics = new(StringComparer.Ordinal)
   {
      [DuplicateEventCodeId] = DuplicateEventCodeRule,
      [AuditEventMustBePartialId] = AuditEventMustBePartialRule,
      [AuditDiffMustBePartialId] = AuditDiffMustBePartialRule,
      [MultipleRoleMarkersId] = MultipleRoleMarkersRule,
      [ConflictingProtectionAttributesId] = ConflictingProtectionRule,
      [EmptyEventCodeId] = EmptyEventCodeRule,
      [UnprotectedSensitivePropertyId] = UnprotectedSensitivePropertyRule,
      [MissingAuditTranslationId] = MissingAuditTranslationRule,
      [UnknownTemplatePlaceholderId] = UnknownTemplatePlaceholderRule,
      [DuplicateAuditTemplateLanguageId] = DuplicateAuditTemplateLanguageRule,
      [MissingRequiredAuditTranslationId] = MissingRequiredAuditTranslationRule,
      [UnsupportedAuditTypeShapeId] = UnsupportedAuditTypeShapeRule
   };
}
