// Test sample for the DiE Helper (never executed): the library that net_embedded.exe carries inside a resource.
namespace HiddenLibrary
{
    public static class Secret
    {
        public static string Message()
        {
            return "loaded from a resource";
        }
    }
}
