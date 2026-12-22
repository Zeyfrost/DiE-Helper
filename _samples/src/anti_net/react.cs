// What the anti-analysis test programs do with an answer (only scanned, never run).
//   hostile (HOSTILE defined): the program quits without a word.
//   harmless: what developers' own helpers do: say so, break into the debugger, and carry on.
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

static class React
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Log(string sName, bool bAnswer)
    {
        Console.WriteLine(sName + ": " + bAnswer);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Quit()  // one level away from the check, as in real programs
    {
#if HOSTILE
        Process.GetCurrentProcess().Kill();
#else
        Console.WriteLine("a debugger is attached");
        Debugger.Break();
#endif
    }
}
