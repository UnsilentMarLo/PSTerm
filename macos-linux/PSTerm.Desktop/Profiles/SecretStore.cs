// PSTerm for macOS and Linux - SecretStore.cs
// Saved passwords. The Windows build keeps them in Profiles/secrets.json, encrypted with DPAPI
// (src/Secrets.ps1), which only that Windows account can read. Here they go to the system's own
// password store instead, under the same names ("profile:<id>", "folder:<path>", a saved
// credential's secretKey), so the connection file means the same on every system:
//
//   macOS   the login Keychain, as "generic password" items of the service "PSTerm"
//           (Keychain Access shows them under that name).
//   Linux   the Secret Service (GNOME Keyring, KWallet) through secret-tool from libsecret,
//           with the attributes service=PSTerm and account=<name>.
//
// With a master password (Vault.cs) they are also kept, encrypted, in the profile folder's
// credentials.dat, so that every computer that uses the folder - Windows PCs too - can read them.
//
// Passwords never go into profiles.json, onto a command line or into a log.

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace PSTerm.Desktop.Profiles;

public static class SecretStore
{
    /// <summary>The service name the items are saved under. $PSTERM_SECRET_SERVICE changes it (for tests).</summary>
    public static string Service => Environment.GetEnvironmentVariable("PSTERM_SECRET_SERVICE") is { Length: > 0 } s ? s : "PSTerm";

    /// <summary>Where passwords are saved, as the editor names it.</summary>
    public static string PlaceName => OperatingSystem.IsMacOS() ? "the Keychain" : "the system keyring";

    /// <summary>Null when passwords can be saved; otherwise why not.</summary>
    public static string? Problem
    {
        get
        {
            if (OperatingSystem.IsMacOS()) return null;
            return SecretTool() == null
                ? "Saving passwords needs secret-tool (package libsecret-tools or libsecret) and a keyring such as GNOME Keyring or KWallet."
                : null;
        }
    }

    public static bool Available => Problem == null;

    /// <summary>
    /// The password saved under a name, or null (none, or it could not be read). With a master password this
    /// computer was given, the profile folder's copy comes first: it is the one every computer shares.
    /// </summary>
    public static string? Get(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        string? shared = null;
        try { shared = Vault.Get(key!); } catch (Exception) { }
        return shared ?? LocalGet(key);
    }

    /// <summary>Save a password (an empty one removes it). Returns null, or what went wrong.</summary>
    public static string? Set(string key, string? value)
    {
        string? problem = LocalSet(key, value);
        try { Vault.Set(key, value); } catch (Exception ex) { problem ??= "The master password copy could not be written: " + ex.Message; }
        return problem;
    }

    /// <summary>Whether a password is saved under a name, readable here or not (one saved on Windows without a
    /// master password is in the profile folder but cannot be read).</summary>
    public static bool IsSaved(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return false;
        if (Get(key) != null) return true;
        try { return Vault.Load().ContainsKey(key!); }
        catch (Exception) { return false; }
    }

    public static void Remove(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        LocalRemove(key);
        try { Vault.Set(key!, null); } catch (Exception) { }
    }

    /// <summary>This computer's own password store only (the Keychain or the keyring).</summary>
    public static string? LocalGet(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        try { return OperatingSystem.IsMacOS() ? Keychain.Get(Service, key!) : LinuxGet(key!); }
        catch (Exception) { return null; }
    }

    public static string? LocalSet(string key, string? value)
    {
        if (string.IsNullOrEmpty(value)) { LocalRemove(key); return null; }
        try { return OperatingSystem.IsMacOS() ? Keychain.Set(Service, key, value!) : LinuxSet(key, value!); }
        catch (Exception ex) { return ex.Message; }
    }

    public static void LocalRemove(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        try
        {
            if (OperatingSystem.IsMacOS()) Keychain.Remove(Service, key!);
            else LinuxRun("clear", key!, null, out _);
        }
        catch (Exception) { }
    }

    // =====================================================================
    // Linux: secret-tool
    // =====================================================================

    private static string? _secretTool;
    private static bool _looked;

    private static string? SecretTool()
    {
        if (_looked) return _secretTool;
        _looked = true;
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "/usr/bin:/bin").Split(':'))
        {
            if (dir.Length == 0) continue;
            string candidate = Path.Combine(dir, "secret-tool");
            if (File.Exists(candidate)) return _secretTool = candidate;
        }
        return null;
    }

    private static int LinuxRun(string verb, string key, string? input, out string output)
    {
        output = "";
        string? tool = SecretTool();
        if (tool == null) return -1;
        var psi = new ProcessStartInfo(tool)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(verb);
        if (verb == "store") psi.ArgumentList.Add("--label=PSTerm: " + key);
        psi.ArgumentList.Add("service");
        psi.ArgumentList.Add(Service);
        psi.ArgumentList.Add("account");
        psi.ArgumentList.Add(key);
        using var p = Process.Start(psi)!;
        // The password goes in on standard input, never as an argument.
        if (input != null) p.StandardInput.Write(input);
        p.StandardInput.Close();
        output = p.StandardOutput.ReadToEnd();
        string error = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(30000)) { try { p.Kill(); } catch (Exception) { } return -1; }
        if (p.ExitCode != 0 && error.Length > 0) output = error.Trim();
        return p.ExitCode;
    }

    private static string? LinuxGet(string key)
    {
        int code = LinuxRun("lookup", key, null, out string output);
        return code == 0 && output.Length > 0 ? output.TrimEnd('\n') : null;
    }

    private static string? LinuxSet(string key, string value)
    {
        if (SecretTool() == null) return Problem;
        int code = LinuxRun("store", key, value, out string output);
        return code == 0 ? null : (output.Length > 0 ? output : "secret-tool could not save the password.");
    }

    // =====================================================================
    // macOS: the Keychain, through Security.framework (SecItem)
    // =====================================================================

    private static class Keychain
    {
        private const string SecurityLib = "/System/Library/Frameworks/Security.framework/Security";
        private const string CoreFoundationLib = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

        private const int ErrSecSuccess = 0;
        private const int ErrSecItemNotFound = -25300;
        private const int ErrSecDuplicateItem = -25299;
        private const int ErrSecUserCanceled = -128;
        private const int ErrSecAuthFailed = -25293;
        private const int ErrSecInteractionNotAllowed = -25308;

        [DllImport(SecurityLib)] private static extern int SecItemCopyMatching(IntPtr query, out IntPtr result);
        [DllImport(SecurityLib)] private static extern int SecItemAdd(IntPtr attributes, IntPtr result);
        [DllImport(SecurityLib)] private static extern int SecItemUpdate(IntPtr query, IntPtr attributesToUpdate);
        [DllImport(SecurityLib)] private static extern int SecItemDelete(IntPtr query);

        [DllImport(CoreFoundationLib)] private static extern void CFRelease(IntPtr cf);
        [DllImport(CoreFoundationLib, CharSet = CharSet.Unicode)]
        private static extern IntPtr CFStringCreateWithCharacters(IntPtr alloc, string chars, nint numChars);
        [DllImport(CoreFoundationLib)] private static extern IntPtr CFDataCreate(IntPtr alloc, byte[] bytes, nint length);
        [DllImport(CoreFoundationLib)] private static extern nint CFDataGetLength(IntPtr data);
        [DllImport(CoreFoundationLib)] private static extern IntPtr CFDataGetBytePtr(IntPtr data);
        [DllImport(CoreFoundationLib)]
        private static extern IntPtr CFDictionaryCreate(IntPtr alloc, IntPtr[] keys, IntPtr[] values, nint count, IntPtr keyCallBacks, IntPtr valueCallBacks);

        private static readonly IntPtr Security = NativeLibrary.Load(SecurityLib);
        private static readonly IntPtr CoreFoundation = NativeLibrary.Load(CoreFoundationLib);

        // The framework's constants are pointers to CFStrings (or to the callback tables themselves).
        private static IntPtr Constant(IntPtr lib, string name) => Marshal.ReadIntPtr(NativeLibrary.GetExport(lib, name));
        private static readonly IntPtr kSecClass = Constant(Security, "kSecClass");
        private static readonly IntPtr kSecClassGenericPassword = Constant(Security, "kSecClassGenericPassword");
        private static readonly IntPtr kSecAttrService = Constant(Security, "kSecAttrService");
        private static readonly IntPtr kSecAttrAccount = Constant(Security, "kSecAttrAccount");
        private static readonly IntPtr kSecAttrLabel = Constant(Security, "kSecAttrLabel");
        private static readonly IntPtr kSecValueData = Constant(Security, "kSecValueData");
        private static readonly IntPtr kSecReturnData = Constant(Security, "kSecReturnData");
        private static readonly IntPtr kSecMatchLimit = Constant(Security, "kSecMatchLimit");
        private static readonly IntPtr kSecMatchLimitOne = Constant(Security, "kSecMatchLimitOne");
        private static readonly IntPtr kCFBooleanTrue = Constant(CoreFoundation, "kCFBooleanTrue");
        private static readonly IntPtr KeyCallBacks = NativeLibrary.GetExport(CoreFoundation, "kCFTypeDictionaryKeyCallBacks");
        private static readonly IntPtr ValueCallBacks = NativeLibrary.GetExport(CoreFoundation, "kCFTypeDictionaryValueCallBacks");

        private static IntPtr Str(string s) => CFStringCreateWithCharacters(IntPtr.Zero, s, s.Length);

        /// <summary>Builds a dictionary; the strings and data made for it are released with <paramref name="owned"/>.</summary>
        private static IntPtr Dict(System.Collections.Generic.List<IntPtr> owned, params (IntPtr Key, IntPtr Value)[] pairs)
        {
            var keys = new IntPtr[pairs.Length];
            var values = new IntPtr[pairs.Length];
            for (int i = 0; i < pairs.Length; i++) { keys[i] = pairs[i].Key; values[i] = pairs[i].Value; }
            IntPtr d = CFDictionaryCreate(IntPtr.Zero, keys, values, pairs.Length, KeyCallBacks, ValueCallBacks);
            owned.Add(d);
            return d;
        }

        private static IntPtr Own(System.Collections.Generic.List<IntPtr> owned, IntPtr cf) { owned.Add(cf); return cf; }

        private static void Release(System.Collections.Generic.List<IntPtr> owned)
        {
            foreach (var cf in owned) if (cf != IntPtr.Zero) CFRelease(cf);
        }

        private static string Describe(int status) => status switch
        {
            ErrSecUserCanceled => "Access to the Keychain was refused.",
            ErrSecAuthFailed => "The Keychain could not be unlocked.",
            ErrSecInteractionNotAllowed => "The Keychain is locked.",
            _ => "The Keychain answered with error " + status + ".",
        };

        public static string? Get(string service, string account)
        {
            var owned = new System.Collections.Generic.List<IntPtr>();
            try
            {
                IntPtr query = Dict(owned,
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, Own(owned, Str(service))),
                    (kSecAttrAccount, Own(owned, Str(account))),
                    (kSecReturnData, kCFBooleanTrue),
                    (kSecMatchLimit, kSecMatchLimitOne));
                int status = SecItemCopyMatching(query, out IntPtr data);
                if (status != ErrSecSuccess || data == IntPtr.Zero) return null;
                owned.Add(data);
                int length = (int)CFDataGetLength(data);
                var bytes = new byte[length];
                Marshal.Copy(CFDataGetBytePtr(data), bytes, 0, length);
                string value = Encoding.UTF8.GetString(bytes);
                Array.Clear(bytes);
                return value;
            }
            finally { Release(owned); }
        }

        public static string? Set(string service, string account, string value)
        {
            var owned = new System.Collections.Generic.List<IntPtr>();
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            try
            {
                IntPtr serviceRef = Own(owned, Str(service));
                IntPtr accountRef = Own(owned, Str(account));
                IntPtr dataRef = Own(owned, CFDataCreate(IntPtr.Zero, bytes, bytes.Length));
                IntPtr add = Dict(owned,
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, serviceRef),
                    (kSecAttrAccount, accountRef),
                    (kSecAttrLabel, Own(owned, Str(service + ": " + account))),
                    (kSecValueData, dataRef));
                int status = SecItemAdd(add, IntPtr.Zero);
                if (status == ErrSecDuplicateItem)
                {
                    IntPtr query = Dict(owned, (kSecClass, kSecClassGenericPassword), (kSecAttrService, serviceRef), (kSecAttrAccount, accountRef));
                    IntPtr change = Dict(owned, (kSecValueData, dataRef));
                    status = SecItemUpdate(query, change);
                }
                return status == ErrSecSuccess ? null : Describe(status);
            }
            finally
            {
                Array.Clear(bytes);
                Release(owned);
            }
        }

        public static void Remove(string service, string account)
        {
            var owned = new System.Collections.Generic.List<IntPtr>();
            try
            {
                IntPtr query = Dict(owned,
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, Own(owned, Str(service))),
                    (kSecAttrAccount, Own(owned, Str(account))));
                int status = SecItemDelete(query);
                if (status != ErrSecSuccess && status != ErrSecItemNotFound) throw new InvalidOperationException(Describe(status));
            }
            finally { Release(owned); }
        }
    }
}
