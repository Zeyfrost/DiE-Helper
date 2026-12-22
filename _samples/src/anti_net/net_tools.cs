// Analysis tools by process name and virtual machines by file (only scanned, never run; see react.cs).
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;

static class NetTools
{
    static readonly string[] Names = {"x64dbg", "x32dbg", "dnSpy", "ollydbg", "procmon", "wireshark"};

    [MethodImpl(MethodImplOptions.NoInlining)]
    static bool ToolFromList()
    {
        foreach (Process process in Process.GetProcesses())
        {
            foreach (string sName in Names)
            {
                if (process.ProcessName.IndexOf(sName, StringComparison.OrdinalIgnoreCase) >= 0) { return true; }
            }
        }

        return false;
    }

    static int Main()
    {
        bool bTool = ToolFromList();
        bool bWindbg = Process.GetProcessesByName("windbg").Length > 0;
#if HOSTILE
        if (bTool) { Environment.Exit(1); }
        if (bWindbg) { Environment.Exit(2); }
        if (File.Exists("C:\\Windows\\System32\\drivers\\VBoxMouse.sys")) { Environment.Exit(3); }
        if (File.Exists("C:\\Windows\\System32\\drivers\\vmhgfs.sys")) { React.Quit(); }
#else
        React.Log("tool", bTool);
        React.Log("windbg", bWindbg);
        React.Log("VirtualBox", File.Exists("C:\\Windows\\System32\\drivers\\VBoxMouse.sys"));
        if (File.Exists("C:\\Windows\\System32\\drivers\\vmhgfs.sys")) { Console.WriteLine("VMware Tools are installed"); }
#endif
        return 0;
    }
}
