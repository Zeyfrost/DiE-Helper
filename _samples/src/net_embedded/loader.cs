// Test sample for the DiE Helper (never executed): loads an assembly kept in a manifest resource, as droppers and
// simple .NET packers do.
using System;
using System.IO;
using System.Reflection;

public static class Program
{
    public static void Main()
    {
        using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.bin"))
        {
            byte[] data = new byte[stream.Length];
            stream.Read(data, 0, data.Length);
            Assembly hidden = Assembly.Load(data);
            Console.WriteLine(hidden.GetType("HiddenLibrary.Secret").GetMethod("Message").Invoke(null, null));
        }
    }
}
