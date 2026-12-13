// PSTerm for macOS and Linux - Vault.cs
// The master password (src/Secrets.ps1, "Master password"): passwords that every computer using the same
// profile folder can read. They sit in the profile folder's credentials.dat, the file the Windows build
// writes, as "v:" entries: AES-256-CBC with HMAC-SHA256 over the entry's name, IV and ciphertext, under a
// random key that the file holds only wrapped with the master password (PBKDF2-SHA256), in the "#vault"
// entry "1|<id>|<iterations>|<salt>|<wrapped key>". The same bytes as on Windows, so a PC and a Mac share
// one file.
//
// A computer that was given the master password keeps the unwrapped key in its own password store (the
// Keychain, or the Linux keyring), as "vaultkey:<id>" - never in the profile folder. The entries Windows
// encrypts with DPAPI cannot be read here; the passwords this computer saves stay in its password store
// as before and, with a master password, are also written to the file for the others.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PSTerm.Desktop.Profiles;

public enum VaultState { None, Locked, Unlocked }

public static class Vault
{
    public const string Entry = "#vault";
    /// <summary>What one guess costs somebody who got hold of the file (as on Windows).</summary>
    public const int DefaultIterations = 600000;
    public static int Iterations { get; set; } = DefaultIterations;

    /// <summary>The names of the passwords the connection list refers to (set by the main window).</summary>
    public static Func<IEnumerable<string>> KnownKeys { get; set; } = () => Array.Empty<string>();

    public static string FilePath => Path.Combine(DataPaths.ProfileFolder, "credentials.dat");

    // ---- the file ----

    /// <summary>credentials.dat as name -> entry. Throws when it is there but cannot be read (it is then never written).</summary>
    public static Dictionary<string, string> Load()
    {
        var table = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!File.Exists(FilePath)) return table;
        string text = SharedFile.Read(FilePath).TrimStart('﻿');
        if (string.IsNullOrWhiteSpace(text)) return table;
        if (JsonNode.Parse(text) is not JsonObject o) throw new InvalidDataException("credentials.dat is not a JSON object.");
        foreach (var (name, value) in o)
            if (value is JsonValue v && v.TryGetValue<string>(out var s)) table[name] = s;
        return table;
    }

    private static Dictionary<string, string>? TryLoad()
    {
        try { return Load(); }
        catch (Exception) { return null; }
    }

    /// <summary>Write the file whole and in one go; the .bak would keep the old way readable, so it goes.</summary>
    public static void Save(Dictionary<string, string> table)
    {
        var o = new JsonObject();
        foreach (var (k, v) in table.OrderBy(kv => kv.Key, StringComparer.Ordinal)) o[k] = v;
        SharedFile.Write(FilePath, o.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        if (File.Exists(FilePath + ".bak")) File.Delete(FilePath + ".bak");
    }

    public sealed record Header(string Id, int Iterations, byte[] Salt, string Wrapped);

    /// <summary>The parts of the "#vault" entry, or null when there is no master password (or it cannot be made out).</summary>
    public static Header? ReadHeader(Dictionary<string, string> table)
    {
        if (!table.TryGetValue(Entry, out var text)) return null;
        var parts = text.Split('|');
        // The id names an item on this computer, so nothing but the 32 hex digits it was made of will do.
        if (parts.Length != 5 || parts[0] != "1" || !System.Text.RegularExpressions.Regex.IsMatch(parts[1], "^[0-9a-f]{32}$")) return null;
        if (!int.TryParse(parts[2], out int iterations) || iterations < 1 || iterations > 10000000) return null;
        try { return new Header(parts[1], iterations, Convert.FromBase64String(parts[3]), parts[4]); }
        catch (FormatException) { return null; }
    }

    // ---- the key this computer keeps ----

    private static readonly Dictionary<string, byte[]> _keys = new();

    private static string KeyName(string id) => "vaultkey:" + id;

    private static byte[]? KeyOf(Header? header)
    {
        if (header == null) return null;
        lock (_keys)
        {
            if (_keys.TryGetValue(header.Id, out var cached)) return cached;
            string? text = SecretStore.LocalGet(KeyName(header.Id));
            if (text == null) return null;
            try { return _keys[header.Id] = Convert.FromBase64String(text); }
            catch (FormatException) { return null; }
        }
    }

    private static void KeepKey(string id, byte[] key)
    {
        string? problem = SecretStore.LocalSet(KeyName(id), Convert.ToBase64String(key));
        if (problem != null) throw new InvalidOperationException("The key could not be kept in " + SecretStore.PlaceName + ": " + problem);
        lock (_keys) _keys[id] = key;
    }

    private static void ForgetKey(string id)
    {
        SecretStore.LocalRemove(KeyName(id));
        lock (_keys) _keys.Remove(id);
    }

    public static VaultState State
    {
        get
        {
            var table = TryLoad();
            var header = table == null ? null : ReadHeader(table);
            if (header == null) return VaultState.None;
            return KeyOf(header) != null ? VaultState.Unlocked : VaultState.Locked;
        }
    }

    // ---- crypto: the same bytes as Protect-PSTermVaultString and Get-PSTermPasswordKey ----

    /// <summary>The 64-byte key (encryption, authentication) a master password stands for.</summary>
    public static byte[] PasswordKey(string password, byte[] salt, int iterations)
    {
        // The same password typed on another keyboard must give the same bytes.
        byte[] bytes = Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC));
        try
        {
            byte[] seed = Rfc2898DeriveBytes.Pbkdf2(bytes, salt, iterations, HashAlgorithmName.SHA256, 32);
            var key = new byte[64];
            HMACSHA256.HashData(seed, Encoding.UTF8.GetBytes("psterm encrypt")).CopyTo(key, 0);
            HMACSHA256.HashData(seed, Encoding.UTF8.GetBytes("psterm authenticate")).CopyTo(key, 32);
            Array.Clear(seed);
            return key;
        }
        finally { Array.Clear(bytes); }
    }

    /// <summary>base64 of IV, ciphertext and tag. The name is part of the tag, so an entry cannot stand in for another.</summary>
    public static string Protect(byte[] key, string name, string value)
    {
        byte[] plain = Encoding.UTF8.GetBytes(value);
        try
        {
            using var aes = Aes.Create();
            aes.Key = key[..32];
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] cipher = aes.EncryptCbc(plain, iv, PaddingMode.PKCS7);
            byte[] body = iv.Concat(cipher).ToArray();
            byte[] tag = HMACSHA256.HashData(key[32..], Encoding.UTF8.GetBytes(name + "\0").Concat(body).ToArray());
            return Convert.ToBase64String(body.Concat(tag).ToArray());
        }
        finally { Array.Clear(plain); }
    }

    /// <summary>The reverse; null for a wrong key, another name or a file that was tampered with.</summary>
    public static string? Unprotect(byte[] key, string name, string value)
    {
        try
        {
            byte[] all = Convert.FromBase64String(value);
            if (all.Length < 64) return null;
            int length = all.Length - 32;
            byte[] tag = HMACSHA256.HashData(key[32..], Encoding.UTF8.GetBytes(name + "\0").Concat(all[..length]).ToArray());
            if (!CryptographicOperations.FixedTimeEquals(tag, all.AsSpan(length))) return null;
            using var aes = Aes.Create();
            aes.Key = key[..32];
            byte[] plain = aes.DecryptCbc(all.AsSpan(16, length - 16), all.AsSpan(0, 16), PaddingMode.PKCS7);
            string text = Encoding.UTF8.GetString(plain);
            Array.Clear(plain);
            return text;
        }
        catch (Exception) { return null; }
    }

    // ---- what the password store asks ----

    /// <summary>The password under a name from the file's master password entries; null when there is none this computer can read.</summary>
    public static string? Get(string name)
    {
        var table = TryLoad();
        if (table == null || !table.TryGetValue(name, out var value) || !value.StartsWith("v:", StringComparison.Ordinal)) return null;
        var key = KeyOf(ReadHeader(table));
        return key == null ? null : Unprotect(key, name, value.Substring(2));
    }

    /// <summary>
    /// A password saved on this computer: with a master password this computer was given, it goes into the file
    /// for the others too. Locked: left to this computer (moved under the master password once it is unlocked).
    /// </summary>
    public static void Set(string name, string? value)
    {
        // Held from reading to writing, so another computer's change in between is not lost.
        using var held = SharedFile.Lock(FilePath);
        Dictionary<string, string> table;
        try { table = Load(); }
        catch (Exception) { return; }
        var key = KeyOf(ReadHeader(table));
        if (key == null) return;
        if (string.IsNullOrEmpty(value))
        {
            if (!table.Remove(name)) return;
        }
        else table[name] = "v:" + Protect(key, name, value);
        Save(table);
    }

    // ---- turning it on, off, unlocking ----

    public sealed record EnableResult(int Moved, int Unreadable);

    /// <summary>
    /// Set a master password, or change it: a new key, and every password this computer can read under it
    /// (the file's, and the ones the connection list names that are in this computer's password store).
    /// </summary>
    public static EnableResult Enable(string password)
    {
        var known = KnownKeys().Distinct().ToList();
        using var held = SharedFile.Lock(FilePath);
        var table = Load();
        var old = ReadHeader(table);
        if (old == null && table.ContainsKey(Entry)) throw new InvalidDataException("credentials.dat has a master password entry that this version cannot read.");
        var oldKey = KeyOf(old);
        if (old != null && oldKey == null) throw new InvalidOperationException("Unlock with the current master password first.");

        var plain = new Dictionary<string, string>(StringComparer.Ordinal);
        int unreadable = 0;
        foreach (var (name, value) in table)
        {
            if (name == Entry) continue;
            string? text = value.StartsWith("v:", StringComparison.Ordinal) && oldKey != null ? Unprotect(oldKey, name, value.Substring(2)) : null;
            // A Windows PC's own (DPAPI) entry: this computer may have the same password itself.
            text ??= SecretStore.LocalGet(name);
            if (text == null) unreadable++; else plain[name] = text;
        }
        foreach (string name in known)
            if (!plain.ContainsKey(name) && !table.ContainsKey(name) && SecretStore.LocalGet(name) is { } local) plain[name] = local;

        string id = Guid.NewGuid().ToString("N");
        byte[] dataKey = RandomNumberGenerator.GetBytes(64);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] passwordKey = PasswordKey(password, salt, Iterations);
        table[Entry] = "1|" + id + "|" + Iterations + "|" + Convert.ToBase64String(salt) + "|" + Protect(passwordKey, id, Convert.ToBase64String(dataKey));
        Array.Clear(passwordKey);
        foreach (var (name, text) in plain) table[name] = "v:" + Protect(dataKey, name, text);

        KeepKey(id, dataKey);
        Save(table);
        if (old != null) ForgetKey(old.Id);
        return new EnableResult(plain.Count, unreadable);
    }

    /// <summary>Give this computer the master password. False when it is not the right one.</summary>
    public static bool Unlock(string password)
    {
        var header = ReadHeader(Load());
        if (header == null || string.IsNullOrEmpty(password)) return false;
        byte[] passwordKey = PasswordKey(password, header.Salt, header.Iterations);
        string? text = Unprotect(passwordKey, header.Id, header.Wrapped);
        Array.Clear(passwordKey);
        if (text == null) return false;
        KeepKey(header.Id, Convert.FromBase64String(text));
        Update();
        return true;
    }

    /// <summary>
    /// On an unlocked computer, put the passwords only this computer has under the master password, so the
    /// others get them too. Returns how many.
    /// </summary>
    public static int Update()
    {
        var known = KnownKeys().Distinct().ToList();
        using var held = SharedFile.Lock(FilePath);
        Dictionary<string, string> table;
        try { table = Load(); }
        catch (Exception) { return 0; }
        var key = KeyOf(ReadHeader(table));
        if (key == null) return 0;
        int moved = 0;
        foreach (string name in known)
        {
            if (table.TryGetValue(name, out var v) && v.StartsWith("v:", StringComparison.Ordinal)) continue;
            if (SecretStore.LocalGet(name) is not { } local) continue;
            table[name] = "v:" + Protect(key, name, local);
            moved++;
        }
        if (moved > 0) Save(table);
        return moved;
    }

    /// <summary>Forget the key on this computer: the master password is asked for again.</summary>
    public static void Lock()
    {
        if (ReadHeader(Load()) is { } header) ForgetKey(header.Id);
    }

    /// <summary>
    /// No master password any more: the passwords under it are kept in this computer's password store, and
    /// the file loses them (other computers can then no longer read them).
    /// </summary>
    public static void Disable()
    {
        using var held = SharedFile.Lock(FilePath);
        var table = Load();
        var header = ReadHeader(table);
        if (header == null) return;
        var key = KeyOf(header) ?? throw new InvalidOperationException("Unlock with the master password first.");
        foreach (var name in table.Keys.ToList())
        {
            if (name == Entry || !table[name].StartsWith("v:", StringComparison.Ordinal)) continue;
            if (Unprotect(key, name, table[name].Substring(2)) is { } text && SecretStore.LocalSet(name, text) is { } problem)
                throw new InvalidOperationException("A password could not be kept in " + SecretStore.PlaceName + ": " + problem);
            table.Remove(name);
        }
        table.Remove(Entry);
        Save(table);
        ForgetKey(header.Id);
    }

    /// <summary>For a forgotten master password: it goes, and with it every password saved under it. Returns how many.</summary>
    public static int Remove()
    {
        using var held = SharedFile.Lock(FilePath);
        var table = Load();
        var header = ReadHeader(table);
        var lost = table.Where(kv => kv.Value.StartsWith("v:", StringComparison.Ordinal)).Select(kv => kv.Key).ToList();
        foreach (var name in lost) table.Remove(name);
        table.Remove(Entry);
        Save(table);
        if (header != null) ForgetKey(header.Id);
        return lost.Count;
    }
}
