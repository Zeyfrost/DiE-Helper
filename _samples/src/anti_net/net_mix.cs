// The answer mixed into a key check: nothing quits, the result is quietly wrong (only scanned, never run). The harmless
// variant asks the same and only reports it.
using System;
using System.Diagnostics;

static class NetMix
{
    static int Check(string sKey)
    {
        int nSum = 0x1234;
#if HOSTILE
        int nMask = Debugger.IsAttached ? 0x5A : 0;
#else
        int nMask = sKey.Length;
        if (Debugger.IsAttached) { Console.WriteLine("key check under a debugger"); }
#endif
        for (int i = 0; i < sKey.Length; i++)
        {
            nSum = (nSum * 31) ^ (sKey[i] ^ nMask);
        }

        return nSum;
    }

    static int Main(string[] args)
    {
        bool bGood = args.Length > 0 && Check(args[0]) == 0x7A31C5;
        Console.WriteLine(bGood ? "yes" : "no");
        return bGood ? 0 : 1;
    }
}
