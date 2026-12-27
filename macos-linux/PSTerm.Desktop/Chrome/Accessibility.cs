// PSTerm for macOS and Linux - Accessibility.cs
// What VoiceOver (and Orca on Linux) is told about the controls PSTerm draws itself: the toolbar and its buttons,
// the tab list, the session list and the terminal (Accessibility.cs of the Windows core, which does the same for
// screen readers there). A drawn button has no control of its own, so it is described by a peer that knows its
// place, its name and how to press it.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.VisualTree;
using PSTerm.Desktop.Sessions;
using PSTerm.Desktop.Terminal;

namespace PSTerm.Desktop.Chrome;

/// <summary>A part of a drawn control: placed by a rectangle in the control, with the control's focus and window.</summary>
public abstract class PartPeer : AutomationPeer
{
    protected readonly Control Owner;
    private AutomationPeer? _parent;

    protected PartPeer(Control owner, AutomationPeer parent) { Owner = owner; _parent = parent; }

    /// <summary>Where the part is, in the owner's coordinates; empty when it is not shown.</summary>
    protected abstract Rect Place { get; }


    protected override Rect GetBoundingRectangleCore()
    {
        var place = Place;
        if (place.Width <= 0 || TopLevel.GetTopLevel(Owner) is not Visual root) return default;
        var transform = Owner.TransformToVisual(root);
        return transform.HasValue ? place.TransformToAABB(transform.Value) : default;
    }

    protected override bool IsOffscreenCore() => Place.Width <= 0;
    protected override void BringIntoViewCore() { }
    protected override string? GetAcceleratorKeyCore() => null;
    protected override string? GetAccessKeyCore() => null;
    protected override string? GetAutomationIdCore() => null;
    protected override IReadOnlyList<AutomationPeer> GetOrCreateChildrenCore() => Array.Empty<AutomationPeer>();
    protected override string GetClassNameCore() => GetType().Name;
    protected override AutomationPeer? GetLabeledByCore() => null;
    protected override AutomationPeer? GetParentCore() => _parent;
    protected override bool HasKeyboardFocusCore() => false;
    protected override bool IsContentElementCore() => true;
    protected override bool IsControlElementCore() => true;
    protected override bool IsEnabledCore() => Owner.IsEffectivelyEnabled;
    protected override bool IsKeyboardFocusableCore() => false;
    protected override void SetFocusCore() => Owner.Focus();
    protected override bool ShowContextMenuCore() => false;
    protected override bool TrySetParent(AutomationPeer? parent) { _parent = parent; return true; }
}

// =========================================================================
// Toolbar
// =========================================================================

public sealed class RibbonPeer : ControlAutomationPeer
{
    private readonly RibbonBar _bar;
    private readonly Dictionary<RibbonItem, RibbonItemPeer> _peers = new();

    public RibbonPeer(RibbonBar owner) : base(owner) { _bar = owner; }

    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.ToolBar;
    protected override string GetNameCore() => AutomationProperties.GetName(_bar) is { Length: > 0 } n ? n : "Toolbar";
    protected override IReadOnlyList<AutomationPeer>? GetChildrenCore()
        => _bar.ShownItems.Select(i => _peers.TryGetValue(i, out var p) ? p : _peers[i] = new RibbonItemPeer(_bar, this, i)).ToList<AutomationPeer>();

    /// <summary>The buttons changed (the window was resized, a button came or went).</summary>
    public void Refresh() => InvalidateChildren();
}

public sealed class RibbonItemPeer : PartPeer, IInvokeProvider, IToggleProvider
{
    private readonly RibbonBar _bar;
    public RibbonItem Item { get; }

    public RibbonItemPeer(RibbonBar bar, AutomationPeer parent, RibbonItem item) : base(bar, parent) { _bar = bar; Item = item; }

    protected override Rect Place => Item.Bounds;
    protected override AutomationControlType GetAutomationControlTypeCore()
        => Item.Toggle ? AutomationControlType.CheckBox : Item.DropDown ? AutomationControlType.SplitButton : AutomationControlType.Button;
    protected override string? GetNameCore() => Item.Text;
    protected override string? GetHelpTextCore() => Item.Tip;
    protected override bool IsEnabledCore() => Item.Enabled && base.IsEnabledCore();
    protected override object? GetProviderCore(Type providerType)
        => providerType == typeof(IToggleProvider) && !Item.Toggle ? null : base.GetProviderCore(providerType);

    public void Invoke() { if (Item.Enabled) _bar.Press(Item); }
    public ToggleState ToggleState => Item.Checked ? ToggleState.On : ToggleState.Off;
    public void Toggle() => Invoke();
}

// =========================================================================
// Tabs
// =========================================================================

public sealed class TabStripPeer : ControlAutomationPeer, ISelectionProvider
{
    private readonly TabStripControl _strip;
    private readonly Dictionary<StripItem, TabPeer> _peers = new();
    private readonly Dictionary<TabGroup, GroupChipPeer> _chips = new();
    private NewTabPeer? _new;

    public TabStripPeer(TabStripControl owner) : base(owner) { _strip = owner; }

    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Tab;
    protected override string GetNameCore() => "Tabs";
    protected override IReadOnlyList<AutomationPeer>? GetChildrenCore()
    {
        foreach (var gone in _peers.Keys.Except(_strip.Items).ToList()) _peers.Remove(gone);
        var groups = _strip.Groups;
        foreach (var gone in _chips.Keys.Except(groups).ToList()) _chips.Remove(gone);
        // In the order of the row: a group's chip stands before its tabs.
        var list = new List<AutomationPeer>();
        TabGroup? previous = null;
        foreach (var i in _strip.Items)
        {
            if (i.Group != null && !ReferenceEquals(i.Group, previous))
                list.Add(_chips.TryGetValue(i.Group, out var c) ? c : _chips[i.Group] = new GroupChipPeer(_strip, this, i.Group));
            previous = i.Group;
            list.Add(_peers.TryGetValue(i, out var p) ? p : _peers[i] = new TabPeer(_strip, this, i));
        }
        list.Add(_new ??= new NewTabPeer(_strip, this));
        return list;
    }

    public bool CanSelectMultiple => false;
    public bool IsSelectionRequired => false;
    public IReadOnlyList<AutomationPeer> GetSelection()
        => _strip.SelectedItem is { } s && _peers.TryGetValue(s, out var p) ? new AutomationPeer[] { p } : Array.Empty<AutomationPeer>();

    public void Refresh() => InvalidateChildren();
}

// Selectable for screen readers that pick from a list, and pressable for VoiceOver on macOS, whose "press"
// (Ctrl+Option+Space, or a click through accessibility) asks for Invoke.
public sealed class TabPeer : PartPeer, ISelectionItemProvider, IInvokeProvider
{
    private readonly TabStripControl _strip;
    private readonly TabStripPeer _list;
    public StripItem Item { get; }

    public TabPeer(TabStripControl strip, TabStripPeer parent, StripItem item) : base(strip, parent) { _strip = strip; _list = parent; Item = item; }

    protected override Rect Place => Item.Bounds;
    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.TabItem;
    protected override string? GetNameCore()
    {
        string name = Item.Title;
        if (Item.State == StripState.Disconnected) name += " (disconnected)";
        else if (Item.State == StripState.Failed) name += " (connection failed)";
        else if (Item.State == StripState.Connecting) name += " (connecting)";
        if (Item.Activity) name += " (new output)";
        if (Item.Group is { } group) name += group.Title.Length > 0 ? " (in group " + group.Title + ")" : " (in a group)";
        return name;
    }
    protected override string? GetHelpTextCore() => Item.Tooltip;

    public bool IsSelected => ReferenceEquals(_strip.SelectedItem, Item);
    public ISelectionProvider? SelectionContainer => _list;
    public void Select() => _strip.Select(Item);
    public void Invoke() => Select();
    public void AddToSelection() => Select();
    public void RemoveFromSelection() { }
}

/// <summary>The chip of a tab group: pressing it folds the group's tabs away or shows them again.</summary>
public sealed class GroupChipPeer : PartPeer, IInvokeProvider
{
    private readonly TabStripControl _strip;
    private readonly TabGroup _group;
    public GroupChipPeer(TabStripControl strip, AutomationPeer parent, TabGroup group) : base(strip, parent) { _strip = strip; _group = group; }

    protected override Rect Place => _strip.ChipRect(_group);
    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Button;
    protected override string? GetNameCore()
        => (_group.Title.Length > 0 ? "Group " + _group.Title : "Group") + (_group.Collapsed ? " (folded away)" : "");
    protected override string? GetHelpTextCore() => "Fold the tabs of this group away, or show them again.";
    public void Invoke() => _strip.ToggleGroup(_group);
}

public sealed class NewTabPeer : PartPeer, IInvokeProvider
{
    private readonly TabStripControl _strip;
    public NewTabPeer(TabStripControl strip, AutomationPeer parent) : base(strip, parent) { _strip = strip; }
    protected override Rect Place => _strip.NewTabPlace;
    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Button;
    protected override string? GetNameCore() => "New connection";
    public void Invoke() => _strip.RequestNewTab();
}

// =========================================================================
// Session list
// =========================================================================

public sealed class SessionTreePeer : ControlAutomationPeer, ISelectionProvider
{
    private readonly SessionTreeView _tree;
    private readonly Dictionary<SessionNode, SessionNodePeer> _peers = new();

    public SessionTreePeer(SessionTreeView owner) : base(owner) { _tree = owner; }

    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Tree;
    protected override string GetNameCore() => AutomationProperties.GetName(_tree) is { Length: > 0 } n ? n : "Connections";
    protected override IReadOnlyList<AutomationPeer>? GetChildrenCore() => PeersOf(_tree.Roots, this);

    internal IReadOnlyList<AutomationPeer> PeersOf(IEnumerable<SessionNode> nodes, AutomationPeer parent)
        => nodes.Where(n => n.Kind != NodeKind.Separator).Select(n => _peers.TryGetValue(n, out var p) ? p : _peers[n] = new SessionNodePeer(_tree, this, parent, n)).ToList<AutomationPeer>();

    public bool CanSelectMultiple => true;
    public bool IsSelectionRequired => false;
    public IReadOnlyList<AutomationPeer> GetSelection()
        => _tree.Picked.Select(n => _peers.TryGetValue(n, out var p) ? p : null).OfType<AutomationPeer>().ToList();

    /// <summary>The list was built again: every node is new.</summary>
    public void Refresh() { _peers.Clear(); InvalidateChildren(); }
    /// <summary>A folder opened or closed.</summary>
    public void RefreshNode(SessionNode node) { if (_peers.TryGetValue(node, out var p)) p.Refresh(); }
}

public sealed class SessionNodePeer : PartPeer, ISelectionItemProvider, IExpandCollapseProvider, IInvokeProvider
{
    private readonly SessionTreeView _tree;
    private readonly SessionTreePeer _list;
    private IReadOnlyList<AutomationPeer>? _children;
    public SessionNode Node { get; }

    public SessionNodePeer(SessionTreeView tree, SessionTreePeer list, AutomationPeer parent, SessionNode node) : base(tree, parent) { _tree = tree; _list = list; Node = node; }

    private bool IsFolder => Node.Children.Count > 0 || Node.Kind is NodeKind.Folder or NodeKind.PinnedSection or NodeKind.PortsSection;

    protected override Rect Place => _tree.RowPlace(Node);
    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.TreeItem;
    protected override string? GetNameCore() => Node.Profile is { } p ? p.Name + (p.Target.Length > 0 && p.Target != p.Name ? ", " + p.Target : "") : Node.Text;
    protected override string? GetHelpTextCore() => Node.Tip;
    protected override string? GetItemTypeCore() => Node.Kind switch
    {
        NodeKind.Folder => "folder", NodeKind.Profile => Node.Profile?.Type + " connection", NodeKind.Port => "serial port", _ => null,
    };
    protected override IReadOnlyList<AutomationPeer> GetOrCreateChildrenCore()
        => !IsFolder || !Node.Expanded ? Array.Empty<AutomationPeer>() : _children ??= _list.PeersOf(Node.Children, this);
    protected override object? GetProviderCore(Type providerType)
    {
        if (providerType == typeof(IExpandCollapseProvider) && !IsFolder) return null;
        if (providerType == typeof(IInvokeProvider) && Node.Kind is not (NodeKind.Profile or NodeKind.Port)) return null;
        return base.GetProviderCore(providerType);
    }

    internal void Refresh() { _children = null; RaiseChildrenChangedEvent(); }

    public bool IsSelected => _tree.IsPicked(Node);
    public ISelectionProvider? SelectionContainer => _list;
    public void Select() => _tree.Select(Node);
    public void AddToSelection() { if (!_tree.IsPicked(Node)) _tree.TogglePicked(Node); }
    public void RemoveFromSelection() { if (_tree.IsPicked(Node)) _tree.TogglePicked(Node); }

    public ExpandCollapseState ExpandCollapseState
        => !IsFolder || Node.Children.Count == 0 ? ExpandCollapseState.LeafNode : Node.Expanded ? ExpandCollapseState.Expanded : ExpandCollapseState.Collapsed;
    public bool ShowsMenu => false;
    public void Expand() { if (!Node.Expanded) _tree.Toggle(Node); }
    public void Collapse() { if (Node.Expanded) _tree.Toggle(Node); }

    /// <summary>Open the connection, as a double click does.</summary>
    public void Invoke() => _tree.Activate(Node);
}

// =========================================================================
// Terminal
// =========================================================================

public sealed class TerminalPeer : ControlAutomationPeer, IValueProvider
{
    private readonly TerminalView _view;

    public TerminalPeer(TerminalView owner) : base(owner) { _view = owner; }

    // A terminal is read as text: a reader asks for the value and gets what is on the screen now.
    protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Document;
    protected override string GetNameCore() => _announcing ?? (AutomationProperties.GetName(_view) is { Length: > 0 } n ? n : "Terminal");
    protected override string GetHelpTextCore() => "The text of the connection. Type to send keys to the device.";
    protected override bool IsKeyboardFocusableCore() => true;

    public bool IsReadOnly => true;
    public string Value => _view.ScreenText();
    public void SetValue(string? value) { }

    private string? _announcing;

    protected override AutomationLiveSetting GetLiveSettingCore() => _view.AnnounceOutput ? AutomationLiveSetting.Polite : AutomationLiveSetting.Off;

    /// <summary>Have new output spoken. On macOS Avalonia announces the name of a live region when its name
    /// changes, and reads the name while the change is raised: for that moment the name is the output.</summary>
    internal void Announce(string text)
    {
        string name = GetName();
        _announcing = text;
        try { RaisePropertyChangedEvent(AutomationElementIdentifiers.NameProperty, name, text); }
        finally { _announcing = null; }
    }
}
