// DiE-Helper test sample: .NET strings hidden behind decryptor calls, as obfuscators write them.
// Only ever SCANNED and decompiled by the Helper - never run it. Built by _samples\build_net_samples.cmd.
//
// Expected from "Decrypt the hidden .NET strings" (8 sites replaced, 1 left; the evidence counts 7 decryptor calls):
//   Main:     D.X(0, 12)  -> "kernel32.dll"
//             D.X(12, 29) -> "http://example.invalid/update"
//             D.C(41, 7)  -> "notepad" (built with text + char: a boxed char must print as the character)
//             D.B("U29m...") -> "Software\Microsoft\Windows\CurrentVersion\Run"
//             T.S[0]      -> "cmd.exe /c whoami"
//             T.S[1]      -> "notepad"
//   T..cctor: D.B("Y21k...") -> "cmd.exe /c whoami", D.X(41, 7) -> "notepad"
// Must stay as they are:
//   Util.Repeat("ab", 3)  a plain helper taking constants (no decoding): not a decryptor
//   D.R(0, 12)            a decryptor whose key comes from the machine (Environment): left, reported as not evaluated
//   Cfg.W[0]              a string table the program assigns again outside its static constructor
using System;
using System.Text;

static class D
{
    // "kernel32.dll" + "http://example.invalid/update" + "notepad", each byte xor 0x5A (stored by the compiler as
    // a field with initial data, filled through RuntimeHelpers.InitializeArray)
    static readonly byte[] K = {
        0x31, 0x3F, 0x28, 0x34, 0x3F, 0x36, 0x69, 0x68, 0x74, 0x3E, 0x36, 0x36, 0x32, 0x2E, 0x2E, 0x2A,
        0x60, 0x75, 0x75, 0x3F, 0x22, 0x3B, 0x37, 0x2A, 0x36, 0x3F, 0x74, 0x33, 0x34, 0x2C, 0x3B, 0x36,
        0x33, 0x3E, 0x75, 0x2F, 0x2A, 0x3E, 0x3B, 0x2E, 0x3F, 0x34, 0x35, 0x2E, 0x3F, 0x2A, 0x3B, 0x3E
    };

    public static string X(int start, int length)
    {
        char[] chars = new char[length];

        for (int i = 0; i < length; i++)
        {
            chars[i] = (char)(K[start + i] ^ 0x5A);
        }

        return new string(chars);
    }

    // text + char: the Framework compiler emits String.Concat(object, object) on a BOXED char, which must print as the
    // character, not as its number
    public static string C(int start, int length)
    {
        string text = "";

        for (int i = 0; i < length; i++)
        {
            text = text + (char)(K[start + i] ^ 0x5A);
        }

        return text;
    }

    public static string B(string text)
    {
        return Encoding.UTF8.GetString(Convert.FromBase64String(text));
    }

    // the key depends on the machine: no static method can know it
    public static string R(int start, int length)
    {
        int key = Environment.ProcessorCount > 0 ? 0x5A : 0x33;
        char[] chars = new char[length];

        for (int i = 0; i < length; i++)
        {
            chars[i] = (char)(K[start + i] ^ key);
        }

        return new string(chars);
    }
}

static class T
{
    public static readonly string[] S = new string[] { D.B("Y21kLmV4ZSAvYyB3aG9hbWk="), D.X(41, 7) };
}

static class Cfg
{
    public static string[] W = new string[] { "first" };

    public static void Reset()
    {
        W = new string[] { "second" };
    }
}

static class Util
{
    public static string Repeat(string text, int count)
    {
        StringBuilder builder = new StringBuilder();

        for (int i = 0; i < count; i++)
        {
            builder.Append(text);
        }

        return builder.ToString();
    }
}

static class Program
{
    static void Main()
    {
        Console.WriteLine(D.X(0, 12));
        Console.WriteLine(D.X(12, 29));
        Console.WriteLine(D.C(41, 7));
        Console.WriteLine(D.B("U29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cUnVu"));
        Console.WriteLine(T.S[0]);
        Console.WriteLine(T.S[1]);
        Console.WriteLine(Util.Repeat("ab", 3));
        Console.WriteLine(D.R(0, 12));
        Console.WriteLine(Cfg.W[0]);
        Cfg.Reset();
    }
}
