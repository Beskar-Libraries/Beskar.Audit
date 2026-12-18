namespace Beskar.Audit.Contracts.Models;

/// <summary>
/// Before-and-after value pair describing a field mutation between two audit snapshots.
/// </summary>
public readonly record struct AuditFieldDiff(AuditFieldValue? Before, AuditFieldValue? After);
