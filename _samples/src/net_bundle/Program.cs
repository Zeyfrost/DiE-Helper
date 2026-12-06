// Test sample for the DiE Helper (never executed): a .NET single-file bundle with a few classes.
using System;
using System.Collections.Generic;

namespace BundleSample
{
    public class Greeter
    {
        private readonly string name;

        public Greeter(string name)
        {
            this.name = name;
        }

        public string Greeting => "hello, " + name;
    }

    public static class Program
    {
        public static void Main(string[] args)
        {
            var greeters = new List<Greeter> { new Greeter("world"), new Greeter("bundle") };

            foreach (var greeter in greeters)
            {
                Console.WriteLine(greeter.Greeting);
            }
        }
    }
}
