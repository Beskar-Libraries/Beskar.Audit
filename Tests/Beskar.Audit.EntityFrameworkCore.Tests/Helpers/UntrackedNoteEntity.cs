namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class UntrackedNoteEntity
{
   public int Id { get; set; }

   public string Body { get; set; } = string.Empty;
}
