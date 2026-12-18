namespace Beskar.Audit.Tests.Helpers;

public sealed class SteppingTimeProvider(DateTimeOffset startUtc) : TimeProvider
{
   private DateTimeOffset _utcNow = startUtc;

   public SteppingTimeProvider()
      : this(new DateTimeOffset(2026, 5, 1, 12, 0, 0, TimeSpan.Zero))
   {
   }

   public override long TimestampFrequency => TimeSpan.TicksPerSecond;

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public override long GetTimestamp()
      => _utcNow.UtcTicks;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);
}
