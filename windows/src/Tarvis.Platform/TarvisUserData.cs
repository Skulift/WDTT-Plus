namespace Tarvis.Platform;

public static class TarvisUserData
{
    private static string? portableRoot;
    public static string Root => portableRoot ??
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Tarvis");

    public static void UsePortableRoot(string directory)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new ArgumentException("Expected an absolute path.", nameof(directory));
        if (Interlocked.CompareExchange(ref portableRoot, Path.GetFullPath(directory), null) != null)
            throw new InvalidOperationException("The portable profile folder has already been initialized.");
    }
}
