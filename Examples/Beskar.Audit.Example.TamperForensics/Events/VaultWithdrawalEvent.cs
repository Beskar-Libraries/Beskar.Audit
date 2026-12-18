using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Enums;

namespace Beskar.Audit.Example.TamperForensics.Events;

[AuditEvent(
   "vault.funds.withdrawn",
   Category = "treasury",
   Severity = AuditSeverity.Security,
   Template = "{ActorId} withdrew {Amount} {Currency} from vault {VaultId} ({Memo})")]
public readonly partial record struct VaultWithdrawalEvent(
   [property: AuditScope("vault")] string VaultId,
   [property: AuditActor] string ActorId,
   decimal Amount,
   string Currency,
   string Memo);
