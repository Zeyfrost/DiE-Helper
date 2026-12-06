// Test sample for the DiE Helper (never executed): a program whose dependency Costura.Fody embeds as a resource.
using Newtonsoft.Json;

namespace CosturaSample
{
    public class Settings
    {
        public string Name { get; set; }
        public int Count { get; set; }
    }

    public static class Program
    {
        public static void Main()
        {
            var settings = new Settings { Name = "costura", Count = 3 };
            System.Console.WriteLine(JsonConvert.SerializeObject(settings));
        }
    }
}
