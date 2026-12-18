namespace Beskar.Audit.Tests.Helpers;

public sealed class DeterministicTimeProvider(DateTimeOffset startUtc) : TimeProvider
{
   private DateTimeOffset _utcNow = startUtc;

   public DeterministicTimeProvider()
      : this(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero))
   {
   }

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);

   public void SetUtcNow(DateTimeOffset utcNow)
      => _utcNow = utcNow;
}
