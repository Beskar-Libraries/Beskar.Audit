using Beskar.Audit.Contracts.Attributes;

[AuditEvent("shape.global.event", Template = "Global {Marker}")]
[AuditTemplate("de", "GlobalDE {Marker}")]
public readonly partial record struct GlobalNamespaceEvent(string Marker, int Rank);
