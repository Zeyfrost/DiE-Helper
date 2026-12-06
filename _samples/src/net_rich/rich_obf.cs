// Test sample for the DiE Helper (never executed): interfaces, overrides, generics, properties, events, nested
// types and enums, to check that renaming keeps every reference matched. The names imitate what obfuscators emit (invisible Hangul fillers, lIlI look-alikes, one-letter names).
using System;
using System.Collections.Generic;

namespace lIlIlIlIl
{
    public enum lIlIlll { m, n }

    public delegate void IlIllI(object sender, int value);

    public interface lIIlIl
    {
        double ﾠﾠ();
        string a { get; }
    }

    internal abstract class lIlIlI : lIIlIl
    {
        public abstract double ﾠﾠ();
        public virtual string a { get { return "shape"; } }
        public event IlIllI b;

        protected void c(int value)
        {
            if (b != null) { b(this, value); }
        }
    }

    internal sealed class IllIlI : lIlIlI
    {
        private readonly double d;

        public IllIlI(double d) { this.d = d; }

        public override double ﾠﾠ() { c(1); return Math.PI * d * d; }
        public override string a { get { return "circle"; } }
    }

    internal sealed class ㅤㅤ : lIlIlI
    {
        private readonly double e;

        public ㅤㅤ(double e) { this.e = e; }

        public override double ﾠﾠ() { return e * e; }
    }

    internal class lllIII<T>
    {
        private T value;

        public lllIII(T value) { this.value = value; }

        public T f() { return value; }

        public TOut g<TOut>(Func<T, TOut> mapper) { return mapper(value); }

        internal class IlIIl
        {
            public lIlIlll h = lIlIlll.n;
        }
    }

    internal static class IIIlll
    {
        private static readonly Dictionary<string, lIIlIl> j = new Dictionary<string, lIIlIl>();

        public static int i { get; private set; }

        public static void k(lIIlIl shape)
        {
            j[shape.a + i] = shape;
            i++;
        }

        public static double q()
        {
            double total = 0;
            foreach (var shape in j.Values) { total += shape.ﾠﾠ(); }
            return total;
        }
    }

    public static class Program
    {
        public static void Main()
        {
            var circle = new IllIlI(2.0);
            circle.b += (sender, value) => Console.WriteLine("changed " + value);
            IIIlll.k(circle);
            IIIlll.k(new ㅤㅤ(3.0));
            var box = new lllIII<int>(IIIlll.i);
            var inner = new lllIII<string>.IlIIl();
            Console.WriteLine(box.g(v => v * 2) + " " + inner.h + " " + IIIlll.q());
        }
    }
}
