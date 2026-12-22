// Debugger questions of .NET programs: the Debugger class and the Windows functions through P/Invoke, asked in place and
// through getters (only scanned, never run; see react.cs).
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

static class NetFlags
{
    [DllImport("kernel32.dll")]
    static extern bool IsDebuggerPresent();

    [DllImport("kernel32.dll", EntryPoint = "CheckRemoteDebuggerPresent")]
    static extern bool AskRemote(IntPtr hProcess, ref bool bPresent);  // renamed: only the entry point tells

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr hProcess, int nClass, ref IntPtr nInfo, int nSize, IntPtr nReturned);

    static bool Native
    {
        [MethodImpl(MethodImplOptions.NoInlining)]
        get { return IsDebuggerPresent(); }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static bool Remote()
    {
        bool bPresent = false;
        AskRemote(Process.GetCurrentProcess().Handle, ref bPresent);
        return bPresent;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    static bool DebugPort()
    {
        IntPtr nPort = IntPtr.Zero;
        int nStatus = NtQueryInformationProcess(Process.GetCurrentProcess().Handle, 7 /* ProcessDebugPort */, ref nPort, IntPtr.Size, IntPtr.Zero);
        return nStatus == 0 && nPort != IntPtr.Zero;
    }

    static int Main(string[] args)
    {
#if HOSTILE
        if (Debugger.IsAttached) { Environment.Exit(1); }
        if (Debugger.IsLogging()) { Environment.FailFast(null); }
        if (Native) { Environment.Exit(2); }
        if (Remote()) { React.Quit(); }
        if (DebugPort()) { Environment.Exit(3); }
#else
        if (Debugger.IsAttached) { Debugger.Break(); }
        if (Debugger.IsLogging()) { Debugger.Log(0, "test", "logging"); }
        React.Log("native", Native);
        if (Remote()) { React.Quit(); }
        if (DebugPort()) { throw new InvalidOperationException("not supported under a debugger"); }
#endif
        Console.WriteLine("hello " + args.Length);
        return 0;
    }
}
