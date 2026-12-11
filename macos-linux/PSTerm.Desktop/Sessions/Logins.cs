// PSTerm for macOS and Linux - Logins.cs
// Which user name and password a connection logs in with, decided as the Windows build decides it
// (src/Store.ps1: Get-PSTermProfileLogin, Get-PSTermFolderLogin, Resolve-PSTermLogin): the
// connection's own (typed, or a saved credential it picks), then what its folders set.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public sealed class Login
{
    public string User = "";
    public string? Password;
    /// <summary>The saved credential the login comes from, or "".</summary>
    public string Credential = "";
    /// <summary>Where the password is kept, or "" (none saved).</summary>
    public string PasswordKey = "";
}

public static class Logins
{
    /// <summary>The saved credential with an id (the "credentials" list of the store), or null.</summary>
    public static JsonObject? CredentialById(ProfileStore store, string? id)
    {
        if (string.IsNullOrEmpty(id)) return null;
        return store.Credentials().FirstOrDefault(c => Profile.Str(c, "id") == id);
    }

    private static JsonObject? Obj(JsonObject? o, string key) => o?[key] as JsonObject;

    /// <summary>What a connection, or a folder's settings, sets itself to log in with.</summary>
    public static (string User, string Key, string Credential) OwnLogin(ProfileStore store, JsonObject? profile)
    {
        if (profile == null) return ("", "", "");
        string user = Profile.Str(Obj(profile, "ssh") ?? new JsonObject(), "user");
        string key = Profile.Str(profile, "credentialKey");
        string name = "";
        var credential = CredentialById(store, Profile.Str(profile, "loginCredentialId"));
        if (credential != null)
        {
            name = Profile.Str(credential, "name");
            key = Profile.Str(credential, "secretKey");
            string credentialUser = Profile.Str(credential, "username");
            if (credentialUser.Length > 0) user = credentialUser;
        }
        return (user, key, name);
    }

    /// <summary>
    /// What the folders of a connection supply: each of user name and password from the nearest folder at
    /// or above the path that has one. A password belongs to a user and is never tried for another one
    /// (on a device with central logins that is a failed attempt, and a lockout, for somebody else).
    /// </summary>
    public static (string User, string UserCredential, string Key, string Credential) FolderLogin(ProfileStore store, string path, string user)
    {
        var chain = new List<JsonObject>();
        for (string current = ProfileStore.JoinFolder(ProfileStore.SplitFolder(path)); current.Length > 0; current = ProfileStore.ParentFolder(current))
            if (store.FolderRecord(current) is { } record && record["defaults"] is JsonObject) chain.Add(record);

        var levels = chain.Select(r => OwnLogin(store, (JsonObject)r["defaults"]!)).ToList();

        // For each level, the user named there or above it.
        var owners = new string[chain.Count];
        string named = "", namedFrom = "";
        for (int i = chain.Count - 1; i >= 0; i--)
        {
            if (levels[i].User.Length > 0) { named = levels[i].User; namedFrom = levels[i].Credential; }
            owners[i] = named;
        }

        string effective = user.Length > 0 ? user : named;
        string key = "", keyFrom = "";
        for (int i = 0; i < chain.Count; i++)
        {
            if (levels[i].Key.Length == 0) continue;
            string owner = i == 0 ? levels[i].User : owners[i];
            if (owner.Length == 0 || owner == effective) { key = levels[i].Key; keyFrom = levels[i].Credential; break; }
        }
        return (named, namedFrom, key, keyFrom);
    }

    /// <summary>The user name and password to log in with. Either may be empty.</summary>
    public static Login Resolve(ProfileStore? store, Profile profile, bool readPassword = true)
    {
        store ??= ProfileStore.Empty;
        var own = OwnLogin(store, profile.Node);
        string user = own.User, key = own.Key, from = own.Credential;
        if (user.Length == 0 || key.Length == 0)
        {
            var folder = FolderLogin(store, profile.Folder, user);
            if (user.Length == 0) { user = folder.User; if (from.Length == 0) from = folder.UserCredential; }
            if (key.Length == 0) { key = folder.Key; if (from.Length == 0) from = folder.Credential; }
        }
        // "Connect as another user": no saved password is tried for them.
        if (Profile.Bool(profile.Node, "askPassword", false)) { key = ""; from = ""; }
        return new Login
        {
            User = user,
            PasswordKey = key,
            Credential = from,
            Password = readPassword && key.Length > 0 ? SecretStore.Get(key) : null,
        };
    }

    /// <summary>The saved passphrase of a connection's SSH key file, or null.</summary>
    public static string? KeyPassphrase(ProfileStore? store, Profile profile)
    {
        if (profile.Type != "SSH" || store == null) return null;
        var credential = CredentialById(store, Profile.Str(profile.Section("ssh"), "passphraseCredentialId"));
        return credential == null ? null : SecretStore.Get(Profile.Str(credential, "secretKey"));
    }
}
