using System.ComponentModel;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Tarvis.Portable;

internal static class Program
{
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemAccount = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier OwnerRights = new("S-1-3-4");
    private const InheritanceFlags ChildFilesAndDirectories = InheritanceFlags.ObjectInherit | InheritanceFlags.ContainerInherit;
    private static readonly string[] RequiredFiles =
        ["Tarvis.App.exe", "Tarvis.App.pri", "tarvis-client.exe", "tarvis-client.exe.sha256", "wintun.dll"];

    [STAThread]
    private static int Main(string[] args)
    {
        bool verifyOnly = args is ["--verify-payload"];
        try
        {
            if (verifyOnly)
            {
                using var package = OpenPackage(out _);
                return 0;
            }
            if (args.Length != 0) return 2;

            string executable = Environment.ProcessPath ?? throw new IOException("Путь к EXE недоступен.");
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(Administrators))
            {
                using var child = Process.Start(new ProcessStartInfo(executable) { UseShellExecute = true, Verb = "runas" });
                return child == null ? 1 : 0;
            }

            return Run(executable);
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223) { return 1; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception or InvalidDataException or ArgumentException)
        {
            if (verifyOnly) Console.Error.WriteLine(error.Message);
            else _ = MessageBox(0, error.Message, "TARVIS Portable", 0x10);
            return 1;
        }
    }

    private static int Run(string executable)
    {
        string basePath = Path.GetDirectoryName(executable) ?? throw new IOException("Папка EXE недоступна.");
        using var pins = new DirectoryPins();
        pins.LockPath(basePath);
        var root = new DirectoryInfo(Path.Combine(basePath, "TARVIS-portable"));
        EnsurePrivateFolder(root, pins);
        using var session = new FileStream(Path.Combine(root.FullName, ".session"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        string data = Directory.CreateDirectory(Path.Combine(root.FullName, "data")).FullName;
        using var package = OpenPackage(out string fingerprint);
        string runtime = Path.Combine(root.FullName, "app-" + fingerprint[..16]);
        if (!Directory.Exists(runtime)) ExtractPackage(package, runtime);
        foreach (string file in RequiredFiles)
            if (!File.Exists(Path.Combine(runtime, file))) throw new IOException("Файлы TARVIS отсутствуют. Удалите папку " + runtime + " и запустите EXE заново.");

        var launch = new ProcessStartInfo(Path.Combine(runtime, "Tarvis.App.exe"))
        {
            WorkingDirectory = runtime,
            UseShellExecute = false
        };
        launch.ArgumentList.Add("--portable");
        launch.ArgumentList.Add(data);
        using var application = Process.Start(launch) ?? throw new IOException("Не удалось запустить TARVIS.");
        application.WaitForExit();
        return application.ExitCode;
    }

    private static ZipArchive OpenPackage(out string fingerprint)
    {
        Assembly assembly = typeof(Program).Assembly;
        fingerprint = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(x => x.Key == "PayloadSha256").Value!;
        Stream package = assembly.GetManifestResourceStream("Tarvis.Portable.Payload.zip") ?? throw new InvalidDataException("Пакет TARVIS отсутствует.");
        try
        {
            if (!Convert.ToHexString(SHA256.HashData(package)).Equals(fingerprint, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Контрольная сумма пакета TARVIS не совпала.");
            package.Position = 0;
            var archive = new ZipArchive(package);
            if (RequiredFiles.Any(name => archive.GetEntry(name) is not { Length: > 0 }))
            {
                archive.Dispose();
                throw new InvalidDataException("В портативном пакете отсутствуют обязательные файлы.");
            }
            return archive;
        }
        catch { package.Dispose(); throw; }
    }

    private static void ExtractPackage(ZipArchive archive, string runtime)
    {
        string stage = runtime + ".tmp-" + Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(stage);
        try
        {
            archive.ExtractToDirectory(stage);
            Directory.Move(stage, runtime);
        }
        finally
        {
            if (Directory.Exists(stage)) Directory.Delete(stage, recursive: true);
        }
    }

    private static void EnsurePrivateFolder(DirectoryInfo directory, DirectoryPins pins)
    {
        if (!directory.Exists)
        {
            var security = new DirectorySecurity();
            security.SetOwner(Administrators);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var identity in new[] { Administrators, SystemAccount })
                security.AddAccessRule(new(identity, FileSystemRights.FullControl, ChildFilesAndDirectories, PropagationFlags.None, AccessControlType.Allow));
            // Child owners must not gain implicit WRITE_DAC from a non-elevated token.
            security.AddAccessRule(new(OwnerRights, FileSystemRights.ReadPermissions, ChildFilesAndDirectories, PropagationFlags.None, AccessControlType.Allow));
            directory.Create(security);
        }

        pins.LockDirectory(directory.FullName);
        var access = directory.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var rules = access.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        if (!access.AreAccessRulesProtected || !Administrators.Equals(access.GetOwner(typeof(SecurityIdentifier))) ||
            rules.Length != 3 || !HasOnlyExpectedRule(Administrators, FileSystemRights.FullControl) ||
            !HasOnlyExpectedRule(SystemAccount, FileSystemRights.FullControl) || !HasOnlyExpectedRule(OwnerRights, FileSystemRights.ReadPermissions))
            throw new UnauthorizedAccessException("Недостаточная защита папки TARVIS-portable. Переместите EXE в другую локальную папку NTFS.");

        bool HasOnlyExpectedRule(SecurityIdentifier identity, FileSystemRights rights) =>
            rules.Count(rule => rule.IdentityReference.Equals(identity) && rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & ~FileSystemRights.Synchronize) == (rights & ~FileSystemRights.Synchronize) &&
                rule.InheritanceFlags == ChildFilesAndDirectories && rule.PropagationFlags == PropagationFlags.None) == 1;
    }

    // Pin the path while the elevated GUI and its DLLs are in use. A junction or
    // directory rename must not redirect an elevated load into a writable folder.
    private sealed class DirectoryPins : IDisposable
    {
        private readonly List<SafeFileHandle> handles = [];
        public void LockPath(string path)
        {
            var parents = new Stack<string>();
            for (var directory = new DirectoryInfo(path); directory.Parent != null; directory = directory.Parent)
                parents.Push(directory.FullName);
            foreach (string parent in parents) LockDirectory(parent);
        }

        public void LockDirectory(string path)
        {
            const uint readAttributes = 0x80, shareReadWrite = 3, openExisting = 3;
            const uint directoryFlags = 0x02200000; // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            var handle = CreateFile(path, readAttributes, shareReadWrite, 0, openExisting, directoryFlags, 0);
            if (handle.IsInvalid)
            {
                int status = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(status, "Не удалось открыть папку: " + path);
            }

            handles.Add(handle);
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Для портативной сборки выберите локальную папку без символических ссылок: " + path);
        }

        public void Dispose()
        {
            for (int i = handles.Count - 1; i >= 0; i--) handles[i].Dispose();
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(nint window, string text, string caption, uint flags);
}
