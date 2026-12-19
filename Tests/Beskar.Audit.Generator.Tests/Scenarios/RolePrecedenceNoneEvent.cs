using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("meta.precedence.none")]
public readonly partial record struct RolePrecedenceNoneEvent(string PlainValue);
