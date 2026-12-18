using Beskar.Audit.Contracts.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Audit.DependencyInjection;

/// <summary>
/// Default <see cref="IAuditBuilder"/> wrapping an <see cref="IServiceCollection"/>.
/// </summary>
public sealed class AuditBuilder(IServiceCollection services) : IAuditBuilder
{
   /// <inheritdoc />
   public IServiceCollection Services { get; } = services ?? throw new ArgumentNullException(nameof(services));
}
