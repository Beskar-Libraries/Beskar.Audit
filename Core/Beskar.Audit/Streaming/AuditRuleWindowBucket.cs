namespace Beskar.Audit.Streaming;

internal sealed class AuditRuleWindowBucket
{
   public Lock Gate { get; } = new();

   public Queue<DateTimeOffset> Timestamps { get; } = new();

   public DateTimeOffset CooldownUntilUtc { get; set; } = DateTimeOffset.MinValue;

   public bool IsEvicted { get; set; }
}
