using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Context;

internal sealed record AuditAmbientScopeNode(AuditContextData Data, AuditAmbientScopeNode? Parent);
