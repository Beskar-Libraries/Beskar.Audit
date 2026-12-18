using BenchmarkDotNet.Running;

namespace Beskar.Audit.Mqtt.Benchmarks;

public static class Program
{
   public static void Main(string[] args)
      => BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
}
