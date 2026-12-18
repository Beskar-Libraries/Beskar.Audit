using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Fluent dependency-injection builder surface extended by Beskar.Audit core, sink, and storage adapter packages.
/// </summary>
public interface IAuditBuilder
{
   /// <summary>Underlying service collection used to register audit services, sinks, enrichers, and storage adapters.</summary>
   public IServiceCollection Services { get; }
}
