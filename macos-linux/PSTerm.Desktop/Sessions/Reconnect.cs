// PSTerm for macOS and Linux - Reconnect.cs
// When a dropped SSH or Telnet connection may be opened again by itself, and when it must not be
// (src/Reconnect.ps1). Never after the device refused the login (that locks accounts), after the user
// logged out, after a normal end, when the very first connection failed, or after too many tries.

using System;
using System.Text;
using System.Text.RegularExpressions;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public readonly record struct ReconnectDecision(bool Reconnect, string Why, int Attempt, int DelaySeconds);

public static class AutoReconnect
{
    public const int MaxAttempts = 12;

    /// <summary>The first wait, in seconds; later ones are two, three and six times as long. The tests shorten it.</summary>
    public static int BaseDelaySeconds = 10;

    public static ReconnectDecision Decide(Profile profile, int attempt, double uptimeSeconds, bool neverConnected, int? exitCode, bool authFailed, string lastCommand)
    {
        ReconnectDecision No(string why) => new(false, why, attempt, 0);
        if (!Profile.Bool(profile.Node, "autoReconnect", false) || profile.Type is not ("SSH" or "Telnet"))
            return No("Automatic reconnection is off for this connection.");
        if (authFailed) return No("The device refused the login, so it is not tried again (that could lock the account).");
        if (Regex.IsMatch(lastCommand.Trim(), "^(exit|logout|quit)$", RegexOptions.IgnoreCase)) return No("You logged out.");
        if (uptimeSeconds >= 60) attempt = 0;
        if (neverConnected && attempt == 0) return No("The connection could not be made in the first place.");
        if (!neverConnected && exitCode == 0 && profile.Type == "SSH") return No("The session ended normally.");
        if (attempt >= MaxAttempts) return No("It did not come back after " + MaxAttempts + " attempts.");
        int next = attempt + 1;
        // Quick at first for a flapping link, then once a minute: a switch can take five minutes and more to reload.
        int delay = BaseDelaySeconds * (next <= 2 ? 1 : next <= 4 ? 2 : next <= 6 ? 3 : 6);
        return new ReconnectDecision(true, "", next, Math.Max(0, delay));
    }

    /// <summary>What a device says when it refuses a login.</summary>
    public const string AuthFailedPattern = "(permission denied|authentication failed|access denied|login invalid|login incorrect|bad passwords|too many authentication failures|no more authentication methods)";
}

/// <summary>Keeps track of the line being typed, to know the last command (exit, logout) when a session ends.</summary>
public sealed class TypedLine
{
    private readonly StringBuilder _buffer = new();
    public string Last { get; private set; } = "";

    public void Feed(string text)
    {
        if (text.Length > 0 && text[0] == '\x1b') return;   // arrows and the like
        foreach (char ch in text)
        {
            if (ch == '\r' || ch == '\n') { Last = _buffer.ToString(); _buffer.Clear(); }
            else if (ch == '\b' || ch == (char)127) { if (_buffer.Length > 0) _buffer.Length--; }
            else if (ch == (char)3 || ch == (char)21) _buffer.Clear();
            else if (ch >= ' ') _buffer.Append(ch);
        }
    }
}
