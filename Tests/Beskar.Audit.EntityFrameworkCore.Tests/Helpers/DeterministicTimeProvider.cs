namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class DeterministicTimeProvider(DateTimeOffset? initialUtc = null) : TimeProvider
{
   private DateTimeOffset _utcNow = initialUtc ?? new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero);

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);
}
