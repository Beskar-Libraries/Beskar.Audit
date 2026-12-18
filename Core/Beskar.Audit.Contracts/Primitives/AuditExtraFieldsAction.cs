namespace Beskar.Audit.Contracts.Primitives;

/// <summary>
/// Callback delegate for writing zero-boxing ad-hoc extra fields into an audit record.
/// </summary>
public delegate void AuditExtraFieldsAction(ref AuditExtraFieldsWriter fields);
