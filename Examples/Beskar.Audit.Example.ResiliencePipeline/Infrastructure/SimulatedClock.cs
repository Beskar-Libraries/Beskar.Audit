namespace Beskar.Audit.Example.ResiliencePipeline.Infrastructure;

public sealed class SimulatedClock(DateTimeOffset? startUtc = null) : TimeProvider
{
   private DateTimeOffset _nowUtc = startUtc ?? new DateTimeOffset(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);

   public override DateTimeOffset GetUtcNow()
      => _nowUtc;

   public void Advance(TimeSpan delta)
      => _nowUtc = _nowUtc.Add(delta);
}
