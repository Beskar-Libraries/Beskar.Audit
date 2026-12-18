namespace Beskar.Audit.Example.TimeTravel.Infrastructure;

public sealed class TimelineClock(DateTimeOffset startUtc) : TimeProvider
{
   private DateTimeOffset _nowUtc = startUtc;

   public override DateTimeOffset GetUtcNow()
      => _nowUtc;

   public void Advance(TimeSpan delta)
      => _nowUtc = _nowUtc.Add(delta);
}
