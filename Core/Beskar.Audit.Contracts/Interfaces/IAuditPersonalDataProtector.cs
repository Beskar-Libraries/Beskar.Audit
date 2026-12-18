namespace Beskar.Audit.Contracts.Interfaces;

/// <summary>
/// Encrypts and decrypts <c>[AuditPersonalData]</c> field values bound to a GDPR data subject identifier.
/// </summary>
public interface IAuditPersonalDataProtector
{
   /// <summary>Protects <paramref name="plaintext"/> for <paramref name="subjectId"/> and <paramref name="propertyName"/>.</summary>
   public string? Protect(string? subjectId, string propertyName, string? plaintext);

   /// <summary>Unprotects a previously encrypted value, returning an erased placeholder if the subject key was shredded.</summary>
   public string? Unprotect(string propertyName, string? protectedValue);
}
