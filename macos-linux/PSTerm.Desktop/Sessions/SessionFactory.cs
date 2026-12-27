// PSTerm for macOS - SessionFactory.cs
// Turns a saved connection into a transport: the macOS side of src/Connect.ps1.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Ports;
using System.Linq;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using Avalonia.Threading;
using PSTerm.Backends;
using PSTerm.Io;
using PSTerm.Desktop.Backends;
using PSTerm.Desktop.Profiles;
using PSTerm.Vt;

namespace PSTerm.Desktop.Sessions;

/// <summary>Lets TerminalSession raise its events on the Avalonia UI thread.</summary>
public sealed class UiThreadInvoker : ISynchronizeInvoke
{
    public static readonly UiThreadInvoker Instance = new();

    public bool InvokeRequired => !Dispatcher.UIThread.CheckAccess();

    public IAsyncResult BeginInvoke(Delegate method, object?[]? args)
    {
        Dispatcher.UIThread.Post(() => method.DynamicInvoke(args));
        return new Done();
    }

    public object? EndInvoke(IAsyncResult result) => null;

    public object? Invoke(Delegate method, object?[]? args) =>
        Dispatcher.UIThread.Invoke(() => method.DynamicInvoke(args));

    private sealed class Done : IAsyncResult
    {
        public object? AsyncState => null;
        public System.Threading.WaitHandle AsyncWaitHandle { get; } = new System.Threading.ManualResetEvent(true);
        public bool CompletedSynchronously => true;
        public bool IsCompleted => true;
    }
}

public static class SessionFactory
{
    public static string? FindProgram(string name)
    {
        foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':').Concat(new[] { "/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin" }))
        {
            if (dir.Length == 0) continue;
            string candidate = Path.Combine(dir, name);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    public static string LoginShell()
    {
        string? shell = Environment.GetEnvironmentVariable("SHELL");
        return !string.IsNullOrEmpty(shell) && File.Exists(shell) ? shell : Platform.FallbackShell;
    }

    /// <summary>Serial ports to offer. On macOS the call-out devices (/dev/cu.*): opening a
    /// /dev/tty.* device waits for a carrier signal a console cable never raises.</summary>
    /// <summary>A serial connection's port name meaning "whichever adapter is plugged in" (as on Windows).</summary>
    public const string AutoPort = "auto";
    public const string AutoPortText = "First available port";

    public static List<string> SerialPorts()
    {
        var ports = new List<string>();
        try
        {
            if (OperatingSystem.IsMacOS())
                ports.AddRange(Directory.GetFiles("/dev", "cu.*").Where(p => !p.EndsWith("Bluetooth-Incoming-Port", StringComparison.Ordinal)));
            else
                ports.AddRange(SerialPort.GetPortNames());
        }
        catch (Exception) { }
        // USB console adapters first: they are what anyone is looking for.
        return ports.OrderBy(p => p.Contains("usb", StringComparison.OrdinalIgnoreCase) ? 0 : 1).ThenBy(p => p, StringComparer.Ordinal).ToList();
    }

    /// <param name="user">The user name to log in as when it comes from elsewhere than the connection's
    /// own field (a saved credential, or a folder's settings).</param>
    public static ITerminalBackend CreateBackend(Profile profile, int cols, int rows, string? user = null)
    {
        switch (profile.Type)
        {
            case "SSH": return CreateSsh(profile, cols, rows, user);
            case "Telnet": return CreateTelnet(profile);
            case "Serial": return CreateSerial(profile);
            case "Shell": return CreateShell(profile, cols, rows);
            default: throw new InvalidOperationException("Unknown connection type '" + profile.Type + "'.");
        }
    }

    private static ITerminalBackend CreateSsh(Profile profile, int cols, int rows, string? user)
    {
        var o = SshOptions(profile, user);

        // The same checks and arguments as on Windows (src/Core/Backends/SshArguments.cs).
        string? found = FindProgram("ssh");
        o.SshProgram = found;
        List<string> args = SshArguments.Build(o);
        string ssh = found ?? throw new FileNotFoundException("The OpenSSH client (ssh) was not found.");
        var argv = new List<string> { "ssh" };
        argv.AddRange(args);
        if (!string.IsNullOrWhiteSpace(o.RemoteCommand)) argv.Add(o.RemoteCommand);

        string label = string.IsNullOrEmpty(o.User) ? "ssh " + o.Host : "ssh " + o.User + "@" + o.Host;
        var backend = new PosixPtyBackend(ssh, argv, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), label);
        backend.SetInitialSize(cols, rows);
        return backend;
    }

    /// <summary>The ssh options a connection describes (New-PSTermSshOptions).</summary>
    public static SshLaunchOptions SshOptions(Profile profile, string? user)
    {
        JsonObject s = profile.Section("ssh");
        var o = new SshLaunchOptions
        {
            Host = Profile.Str(s, "host").Trim(),
            User = string.IsNullOrWhiteSpace(user) ? Profile.Str(s, "user").Trim() : user.Trim(),
            Port = Profile.Int(s, "port", 22),
            IdentityFile = LocalPath(Profile.Str(s, "identityFile")),
            CertificateFile = LocalPath(Profile.Str(s, "certificateFile")),
            IdentitiesOnly = Profile.Bool(s, "identitiesOnly", false),
            RsaSha1 = Profile.Bool(s, "rsaSha1", false),
            ProxyJump = Profile.Str(s, "proxyJump").Trim(),
            RemoteCommand = Profile.Str(s, "remoteCommand"),
            ForwardAgent = Profile.Bool(s, "forwardAgent", false),
            Compression = Profile.Bool(s, "compression", false),
            AllowLegacyAlgorithms = Profile.Bool(s, "allowLegacyAlgorithms", false),
            KeepAliveSeconds = Profile.Int(s, "keepAliveSeconds", 30),
        };
        o.ExtraOptions.AddRange(Profile.StrList(s, "extraOptions"));
        o.LocalForwards.AddRange(Profile.StrList(s, "localForwards"));
        o.RemoteForwards.AddRange(Profile.StrList(s, "remoteForwards"));
        o.DynamicForwards.AddRange(Profile.StrList(s, "dynamicForwards"));
        // Trust a host key seen for the first time without asking. "accept-new" still refuses a key
        // that has CHANGED, which is the case that matters.
        if (Profile.Bool(s, "autoAcceptHostKey", false)) o.ExtraOptions.Add("StrictHostKeyChecking=accept-new");
        // The key is remembered under this connection instead of under the address, for reused addresses.
        if (Profile.Bool(s, "ownHostKey", false)) SshArguments.UseOwnHostKey(o, profile.Id);
        return o;
    }

    /// <summary>A key path from a profile made on Windows (C:\Users\...) means nothing here; ~ is ssh's to expand.</summary>
    private static string LocalPath(string path)
    {
        path = path.Trim();
        if (path.Length == 0) return path;
        if (path.Length > 2 && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) return string.Empty;
        if (path.StartsWith("\\\\", StringComparison.Ordinal)) return string.Empty;
        return path;
    }

    private static ITerminalBackend CreateTelnet(Profile profile)
    {
        JsonObject t = profile.Section("telnet");
        var settings = new TelnetSettings
        {
            Host = Profile.Str(t, "host").Trim(),
            Port = Profile.Int(t, "port", 23),
            TerminalType = Profile.Str(t, "terminalType", "xterm-256color"),
            ActiveNegotiation = Profile.Bool(t, "activeNegotiation", true),
            Binary = Profile.Bool(t, "binary", true),
            KeepAliveSeconds = Profile.Int(t, "keepAliveSeconds", 0),
        };
        if (string.IsNullOrEmpty(settings.Host)) throw new ArgumentException("A Telnet connection needs a host.");
        return new TelnetBackend(settings);
    }

    private static ITerminalBackend CreateSerial(Profile profile)
    {
        JsonObject s = profile.Section("serial");
        var settings = new SerialSettings
        {
            PortName = Profile.Str(s, "portName").Trim(),
            BaudRate = Profile.Int(s, "baudRate", 9600),
            DataBits = Profile.Int(s, "dataBits", 8),
            Parity = Enum.TryParse(Profile.Str(s, "parity", "None"), true, out Parity p) ? p : Parity.None,
            StopBits = Enum.TryParse(Profile.Str(s, "stopBits", "One"), true, out StopBits sb) ? sb : StopBits.One,
            Handshake = Enum.TryParse(Profile.Str(s, "handshake", "None"), true, out Handshake h) ? h : Handshake.None,
            DtrEnable = Profile.Bool(s, "dtrEnable", true),
            RtsEnable = Profile.Bool(s, "rtsEnable", true),
            ReconnectOnDisconnect = Profile.Bool(s, "reconnect", true),
        };
        // "First available port": the first adapter plugged in now (USB first), and the one it comes back as.
        if (settings.PortName == AutoPort)
        {
            settings.PortName = SerialPorts().FirstOrDefault(p => !p.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase) && !p.Contains("debug-console", StringComparison.OrdinalIgnoreCase)) ?? "";
            if (settings.PortName.Length == 0) throw new ArgumentException("No serial adapter is plugged in. Plug in the console cable and press Enter.");
            settings.FollowNewPort = true;
        }
        if (string.IsNullOrEmpty(settings.PortName)) throw new ArgumentException("Choose a serial port.");
        // A port name from a PC ("COM3") is not a device here.
        if (!settings.PortName.StartsWith("/", StringComparison.Ordinal))
            throw new ArgumentException("'" + settings.PortName + "' is a Windows port name. Edit the connection and choose a port on this computer (such as /dev/cu.usbserial-... or /dev/ttyUSB0).");
        // RTS cannot be set by hand while hardware flow control drives it.
        if (settings.Handshake == Handshake.RequestToSend || settings.Handshake == Handshake.RequestToSendXOnXOff) settings.RtsEnable = false;
        return new SerialBackend(settings);
    }

    private static ITerminalBackend CreateShell(Profile profile, int cols, int rows)
    {
        JsonObject sh = profile.Section("shell");
        string command = Profile.Str(sh, "commandLine").Trim();
        string cwd = Profile.Str(sh, "workingDirectory").Trim();
        if (cwd.StartsWith("~", StringComparison.Ordinal)) cwd = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + cwd.Substring(1);
        if (cwd.Length == 0 || !Directory.Exists(cwd)) cwd = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        string shell = LoginShell();
        string shellName = Path.GetFileName(shell);
        // A command written for Windows (cmd, PowerShell, WSL) is not run here: the shell opens instead.
        bool windowsCommand = command.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || command.Contains(".exe ", StringComparison.OrdinalIgnoreCase)
                              || command.Equals("cmd", StringComparison.OrdinalIgnoreCase) || command.Equals("powershell", StringComparison.OrdinalIgnoreCase);
        PosixPtyBackend backend;
        if (command.Length == 0 || windowsCommand)
            // "-zsh" as argv[0] makes it a login shell, as Terminal.app starts it, so the profile files run.
            backend = new PosixPtyBackend(shell, new[] { "-" + shellName }, cwd, shellName);
        else
            backend = new PosixPtyBackend(shell, new[] { shellName, "-l", "-c", command }, cwd, command);
        backend.SetInitialSize(cols, rows);
        return backend;
    }

    public static KeyEncoderSettings KeySettings(Profile profile)
    {
        JsonObject t = profile.Section("terminal");
        return new KeyEncoderSettings
        {
            Backspace = Enum.TryParse(Profile.Str(t, "backspace", "Delete"), true, out BackspaceMode b) ? b : BackspaceMode.Delete,
            FunctionKeys = Enum.TryParse(Profile.Str(t, "functionKeys", "Xterm"), true, out FunctionKeyMode f) ? f : FunctionKeyMode.Xterm,
            AltSendsEscape = Profile.Bool(t, "altSendsEscape", true),
            EnterSendsCrLf = Profile.Bool(t, "enterSendsCrLf", false),
        };
    }

    public static TerminalEncoding Encoding(Profile profile) =>
        Enum.TryParse(Profile.Str(profile.Section("terminal"), "encoding", "Utf8"), true, out TerminalEncoding e) ? e : TerminalEncoding.Utf8;

    /// <summary>The session log, or null when logging is off. Mirrors New-PSTermLogger.</summary>
    public static SessionLogger? CreateLogger(Profile profile, out string? failure)
    {
        failure = null;
        JsonObject l = profile.Section("logging");
        if (!Profile.Bool(l, "enabled", false)) return null;

        // Templates written on Windows use backslashes; a relative one is under PSTerm's data folder.
        string template = Profile.Str(l, "pathTemplate", "Logs/{name}-{date}.log").Replace('\\', '/');
        if (template.Length == 0) template = "Logs/{name}-{date}.log";
        // A connection is a file that gets copied between computers, so where it logs is checked: a Windows
        // drive path means nothing here, '..' could leave any folder, and a log must be a .log or .txt file,
        // so no template (with append on) can add to ~/.zshrc or the like.
        string ext = Path.GetExtension(template).ToLowerInvariant();
        if (Regex.IsMatch(template, "^[A-Za-z]:") || Regex.IsMatch(template, "(^|/)\\.\\.(/|$)") || (ext != ".log" && ext != ".txt"))
            template = "Logs/{name}-{date}.log";
        if (template.StartsWith("~/", StringComparison.Ordinal)) template = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), template.Substring(2));
        if (!Path.IsPathRooted(template)) template = Path.Combine(DataPaths.Root, template);

        var options = new SessionLoggerOptions
        {
            PathTemplate = template,
            Format = Enum.TryParse(Profile.Str(l, "format", "PlainText"), true, out LogFormat f) ? f : LogFormat.PlainText,
            IncludeInput = Profile.Bool(l, "includeInput", false),
            MaskPasswords = Profile.Bool(l, "maskPasswords", true),
            MaxBytes = Profile.Int(l, "maxBytes", 0),
            Append = Profile.Bool(l, "append", true),
        };

        var tokens = new Dictionary<string, string>
        {
            ["name"] = profile.Name,
            ["session"] = profile.Name,
            ["folder"] = profile.Folder,
            ["host"] = profile.Type switch
            {
                "Telnet" => Profile.Str(profile.Section("telnet"), "host"),
                "Serial" => Path.GetFileName(Profile.Str(profile.Section("serial"), "portName")),
                "Shell" => "local",
                _ => Profile.Str(profile.Section("ssh"), "host"),
            },
            ["user"] = Profile.Str(profile.Section("ssh"), "user"),
            ["port"] = profile.Type switch
            {
                "Telnet" => Profile.Int(profile.Section("telnet"), "port", 23).ToString(),
                "Serial" => Path.GetFileName(Profile.Str(profile.Section("serial"), "portName")),
                "Shell" => "local",
                _ => Profile.Int(profile.Section("ssh"), "port", 22).ToString(),
            },
        };

        try { return new SessionLogger(options, tokens); }
        catch (Exception ex) { failure = ex.Message; return null; } // Logging never stops a connection.
    }
}
