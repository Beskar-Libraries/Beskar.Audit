using Microsoft.EntityFrameworkCore;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class EmptyUnmappedDbContext(DbContextOptions<EmptyUnmappedDbContext> options) : DbContext(options);
