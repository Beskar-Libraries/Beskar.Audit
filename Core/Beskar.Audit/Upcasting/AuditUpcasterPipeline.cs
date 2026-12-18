using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Upcasting;

/// <summary>
/// Deterministically chains registered <see cref="IAuditEventUpcaster"/> steps (for example, v1 -&gt; v2 -&gt; v3).
/// </summary>
public sealed class AuditUpcasterPipeline : IAuditUpcasterPipeline
{
   private const int MaxUpcastSteps = 64;

   private readonly Lock _gate = new();
   private readonly Dictionary<(string EventCode, int FromVersion), IAuditEventUpcaster> _steps = [];

   /// <summary>Gets the number of registered schema upcaster steps.</summary>
   public int Count
   {
      get
      {
         using (_gate.EnterScope())
         {
            return _steps.Count;
         }
      }
   }

   /// <summary>Registers an <see cref="IAuditEventUpcaster"/> step in the pipeline.</summary>
   public AuditUpcasterPipeline Register(IAuditEventUpcaster upcaster)
   {
      ArgumentNullException.ThrowIfNull(upcaster);
      ArgumentException.ThrowIfNullOrWhiteSpace(upcaster.EventCode);

      if (upcaster.ToVersion <= upcaster.FromVersion)
      {
         throw new ArgumentException("ToVersion must be strictly greater than FromVersion.", nameof(upcaster));
      }

      using (_gate.EnterScope())
      {
         _steps[(upcaster.EventCode, upcaster.FromVersion)] = upcaster;
      }

      return this;
   }

   /// <summary>Registers a delegate-based upcaster step for <paramref name="eventCode"/>.</summary>
   public AuditUpcasterPipeline Register(
      string eventCode,
      int fromVersion,
      int toVersion,
      AuditUpcasterTransform transform)
      => Register(new DelegateAuditEventUpcaster(eventCode, fromVersion, toVersion, transform));

   /// <inheritdoc />
   public ReadOnlyMemory<byte> Upcast(
      string eventCode,
      int currentVersion,
      int targetVersion,
      ReadOnlyMemory<byte> utf8Json)
   {
      if (currentVersion >= targetVersion)
      {
         return utf8Json;
      }

      var data = utf8Json;
      var version = currentVersion;
      var hops = 0;

      while (version < targetVersion && hops++ < MaxUpcastSteps)
      {
         IAuditEventUpcaster? step;

         using (_gate.EnterScope())
         {
            if (!_steps.TryGetValue((eventCode, version), out step))
            {
               break;
            }
         }

         if (step.ToVersion > targetVersion)
         {
            break;
         }

         data = step.Upcast(data.Span);
         version = step.ToVersion;
      }

      return data;
   }
}
