namespace Beskar.Audit.Upcasting;

/// <summary>
/// Delegate transforming a historical UTF-8 JSON audit payload span to a newer schema version.
/// </summary>
public delegate ReadOnlyMemory<byte> AuditUpcasterTransform(ReadOnlySpan<byte> utf8Json);
