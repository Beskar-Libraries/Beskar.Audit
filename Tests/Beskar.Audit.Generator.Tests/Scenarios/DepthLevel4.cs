namespace Beskar.Audit.Generator.Tests.Scenarios;

public sealed record DepthLevel4(string DeepValue)
{
   public override string ToString()
      => $"Depth4:{DeepValue}";
}
