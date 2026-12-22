// A check that runs before Main: in the module initializer (.NET 5 and later) or, with the Framework's compiler, in the
// start-up class's static constructor (only scanned, never run; see react.cs).
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

static class NetInit
{
#if NETCOREAPP
    [ModuleInitializer]
    internal static void First()
#else
    static NetInit()
#endif
    {
        if (Debugger.IsAttached)
        {
#if HOSTILE
            Environment.FailFast(null);
#else
            Console.WriteLine("started under a debugger");
#endif
        }
    }

    static void Main()
    {
        Console.WriteLine("hello");
    }
}
