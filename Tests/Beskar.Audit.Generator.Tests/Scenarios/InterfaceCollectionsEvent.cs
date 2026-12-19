using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("collections.interfaces.nested")]
public sealed partial record InterfaceCollectionsEvent(
   [property: AuditSubject] string OwnerId,
   IReadOnlyList<string> ReadOnlyStrings,
   IList<int> MutableInts,
   ICollection<string> TagCollection,
   IReadOnlyCollection<int> ReadOnlyInts,
   IEnumerable<string> EnumerableStrings,
   IDictionary<string, int> MutableMap,
   IReadOnlyDictionary<string, string> ReadOnlyMap,
   List<NestedAuditPayload> NestedList,
   Dictionary<string, NestedAuditPayload> NestedMap,
   List<string?> NullableElements,
   Dictionary<int, string>? IntKeyedMap,
   NestedStructPayload StructDetail,
   NestedStructPayload? OptionalStructDetail,
   ProtectedNestedDetail? ProtectedDetail,
   DepthLevel1? DeepHierarchy);
