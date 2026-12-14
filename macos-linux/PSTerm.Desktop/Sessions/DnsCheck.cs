// PSTerm for macOS and Linux - DnsCheck.cs
// "Check names in DNS" (Invoke-PSTermDnsCheck in src/Ui/PortsAndNames.ps1, Get-PSTermDnsProposals in
// src/Store.ps1): what DNS says about the SSH and Telnet connections of a folder, and what is out of step.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PSTerm.Automation;
using PSTerm.Desktop.Profiles;

namespace PSTerm.Desktop.Sessions;

public enum DnsKind { Rename, Address, NotFound }

/// <summary>One connection asked about: the host as set, the name asked for (with its domain), and the answers.</summary>
public sealed class DnsEntry
{
    public string Id = "";
    public string Name = "";
    public string Host = "";
    public string Query = "";
    /// <summary>The short name DNS gives the address, or "".</summary>
    public string Reverse = "";
    /// <summary>The address DNS gives the name, or "".</summary>
    public string Forward = "";
    public NameLookup? ReverseLookup, ForwardLookup;

    public bool Done => (ReverseLookup == null || ReverseLookup.Done) && (ForwardLookup == null || ForwardLookup.Done);

    /// <summary>Take what the lookups found.</summary>
    public void Take()
    {
        if (ReverseLookup is { Done: true }) Reverse = ReverseLookup.Name;
        if (ForwardLookup is { Done: true }) Forward = ForwardLookup.Address;
    }
}

public sealed record DnsProposal(DnsKind Kind, string Id, string To, string Text);

public static class DnsCheck
{
    /// <summary>The SSH and Telnet connections among those given that have a host, with what is to be asked.</summary>
    public static List<DnsEntry> Entries(ProfileStore store, IEnumerable<Profile> profiles)
    {
        var entries = new List<DnsEntry>();
        foreach (var p in profiles)
        {
            if (p.Type is not ("SSH" or "Telnet")) continue;
            string host = Profile.Str(p.Section(p.Type == "SSH" ? "ssh" : "telnet"), "host").Trim();
            if (host.Length == 0) continue;
            string domain = FolderSettings.DnsDomain(store, p.Node, p.Folder).Domain;
            // For an address the connection's own name is asked for, when it can be a host name.
            string query = !NameLookup.LooksLikeAddress(host) ? FolderSettings.QueryName(host, domain)
                : Regex.IsMatch(p.Name, "^[A-Za-z0-9][A-Za-z0-9.-]*$") ? FolderSettings.QueryName(p.Name, domain) : "";
            entries.Add(new DnsEntry { Id = p.Id, Name = p.Name, Host = host, Query = query });
        }
        return entries;
    }

    public static void Start(IEnumerable<DnsEntry> entries)
    {
        foreach (var e in entries)
        {
            if (NameLookup.LooksLikeAddress(e.Host)) e.ReverseLookup = NameLookup.Start(e.Host);
            if (e.Query.Length > 0) e.ForwardLookup = NameLookup.StartForward(e.Query);
        }
    }

    /// <summary>
    /// For a connection set to an address: its name differs from DNS's: Rename; its own name (with the domain)
    /// points somewhere else: Address. For one set to a name that DNS does not know: NotFound.
    /// </summary>
    public static List<DnsProposal> Proposals(IEnumerable<DnsEntry> entries)
    {
        var found = new List<DnsProposal>();
        bool Differs(string a, string b) => !string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        foreach (var e in entries)
        {
            if (NameLookup.LooksLikeAddress(e.Host))
            {
                if (e.Reverse.Length > 0 && Differs(e.Reverse, e.Name))
                    found.Add(new DnsProposal(DnsKind.Rename, e.Id, e.Reverse, e.Name + "  ->  " + e.Reverse + "   (" + e.Host + ")"));
                else if (e.Forward.Length > 0 && Differs(e.Forward, e.Host))
                    found.Add(new DnsProposal(DnsKind.Address, e.Id, e.Forward, e.Name + ":  " + e.Host + "  ->  " + e.Forward + "   (" + e.Query + ")"));
                else if (e.Reverse.Length == 0 && e.Forward.Length == 0)
                    found.Add(new DnsProposal(DnsKind.NotFound, e.Id, "", e.Name + "   (" + e.Host + " has no name in DNS)"));
            }
            else if (e.Forward.Length == 0)
                found.Add(new DnsProposal(DnsKind.NotFound, e.Id, "", e.Name + "   (" + e.Query + " is not in DNS)"));
        }
        return found;
    }

    /// <summary>Make the changes picked. Returns how many were renamed and how many got a new address.</summary>
    public static (int Renamed, int Moved) Apply(ProfileStore store, IEnumerable<DnsProposal> picked)
    {
        int renamed = 0, moved = 0;
        foreach (var proposal in picked)
        {
            var p = store.Profiles.FirstOrDefault(x => x.Id == proposal.Id);
            if (p == null) continue;
            if (proposal.Kind == DnsKind.Rename)
            {
                p.Name = SessionFiles.UniqueName(store, proposal.To, p.Id);
                p.Node["autoName"] = false;
                renamed++;
            }
            else if (proposal.Kind == DnsKind.Address)
            {
                p.Section(p.Type == "SSH" ? "ssh" : "telnet")["host"] = proposal.To;
                moved++;
            }
        }
        return (renamed, moved);
    }
}
