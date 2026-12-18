using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Generator.Tests.Scenarios;

[assembly: AuditSupportedLanguages("en", "de", DefaultLanguage = "en")]
[assembly: AuditEventTemplate(typeof(ComplexPayloadEvent), "de", "Komplex {Label}")]
