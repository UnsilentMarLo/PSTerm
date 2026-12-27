// PSTerm - Accessibility.cs
// What a screen reader (or any UI Automation client) sees of the controls PSTerm paints itself.
// A control that draws its own pixels has, by default, no name, no role and nothing to press:
// Narrator announces "pane" and nothing else. These objects give the toolbar, the tab strip and the
// terminal text a name, a role, a state, a position and a way to press or select them.
//
// C# 5 only - see Cell.cs for why.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace PSTerm.Render
{
    // =========================================================================
    // Toolbar
    // =========================================================================

    internal sealed class RibbonAccessible : Control.ControlAccessibleObject
    {
        private readonly RibbonBar _bar;

        public RibbonAccessible(RibbonBar owner) : base(owner) { _bar = owner; }

        public override AccessibleRole Role { get { return AccessibleRole.ToolBar; } }
        public override string Name
        {
            get { return string.IsNullOrEmpty(base.Name) ? "Toolbar" : base.Name; }
            set { base.Name = value; }
        }
        public override int GetChildCount() { return _bar.AccessibleItems().Count; }
        public override AccessibleObject GetChild(int index)
        {
            IList<RibbonItem> items = _bar.AccessibleItems();
            if (index < 0 || index >= items.Count) return null;
            return new RibbonItemAccessible(this, _bar, items[index], index);
        }
    }

    internal sealed class RibbonItemAccessible : AccessibleObject
    {
        private readonly RibbonAccessible _parent;
        private readonly RibbonBar _bar;
        private readonly RibbonItem _item;
        private readonly int _index;

        public RibbonItemAccessible(RibbonAccessible parent, RibbonBar bar, RibbonItem item, int index)
        {
            _parent = parent; _bar = bar; _item = item; _index = index;
        }

        public override string Name
        {
            get { return _item.Text; }
            set { }
        }
        public override string Description { get { return _item.Tip; } }
        public override string DefaultAction { get { return _item.DropDown ? "Open the menu" : (_item.Toggle ? "Toggle" : "Press"); } }
        public override void DoDefaultAction()
        {
            // A button may open a window that waits for an answer; that must not happen inside the reader's own call.
            RibbonItem item = _item;
            RibbonBar bar = _bar;
            if (bar.IsHandleCreated) bar.BeginInvoke(new Action(delegate { bar.ActivateItem(item); }));
            else bar.ActivateItem(item);
        }
        public override AccessibleObject Parent { get { return _parent; } }

        public override AccessibleRole Role
        {
            get
            {
                if (_item.Toggle) return AccessibleRole.CheckButton;
                if (_item.DropDown) return AccessibleRole.ButtonDropDown;
                return AccessibleRole.PushButton;
            }
        }

        public override AccessibleStates State
        {
            get
            {
                AccessibleStates s = AccessibleStates.None;
                if (!_item.Enabled) s |= AccessibleStates.Unavailable; else s |= AccessibleStates.Focusable;
                if (_item.Checked) s |= AccessibleStates.Checked;
                if (_item.Overflowed) s |= AccessibleStates.Offscreen;
                return s;
            }
        }

        public override Rectangle Bounds
        {
            get
            {
                // An item that did not fit is reached through the "more" button; it has no place of its own.
                Rectangle r = _item.Overflowed ? Rectangle.Empty : _item.Bounds;
                return _bar.RectangleToScreen(r);
            }
        }

        public override AccessibleObject Navigate(AccessibleNavigation direction)
        {
            switch (direction)
            {
                case AccessibleNavigation.Next: return _parent.GetChild(_index + 1);
                case AccessibleNavigation.Previous: return _parent.GetChild(_index - 1);
                default: return base.Navigate(direction);
            }
        }
    }

    // =========================================================================
    // Tab strip
    // =========================================================================

    internal sealed class TabStripAccessible : Control.ControlAccessibleObject
    {
        private readonly TabStrip _strip;

        public TabStripAccessible(TabStrip owner) : base(owner) { _strip = owner; }

        public override AccessibleRole Role { get { return AccessibleRole.PageTabList; } }
        public override string Name
        {
            get { return string.IsNullOrEmpty(base.Name) ? "Open connections" : base.Name; }
            set { base.Name = value; }
        }
        public override int GetChildCount() { return _strip.Count + (_strip.ShowNewTabButton ? 1 : 0); }
        public override AccessibleObject GetChild(int index)
        {
            if (index < 0 || index >= GetChildCount()) return null;
            if (index < _strip.Count) return new TabAccessible(this, _strip, index);
            return new NewTabAccessible(this, _strip, index);
        }
    }

    internal sealed class TabAccessible : AccessibleObject
    {
        private readonly TabStripAccessible _parent;
        private readonly TabStrip _strip;
        private readonly int _index;

        public TabAccessible(TabStripAccessible parent, TabStrip strip, int index) { _parent = parent; _strip = strip; _index = index; }

        private TabStripItem Item { get { return (_index < _strip.Items.Count) ? _strip.Items[_index] : null; } }

        public override string Name
        {
            get
            {
                TabStripItem item = Item;
                if (item == null) return "";
                string name = item.Title;
                if (item.State == TabState.Disconnected) name += " (disconnected)";
                else if (item.State == TabState.Failed) name += " (connection failed)";
                else if (item.State == TabState.Connecting) name += " (connecting)";
                if (item.Activity) name += " (new output)";
                if (item.Group != null)
                    name += " (in group " + (string.IsNullOrEmpty(item.Group.Title) ? "without a name" : item.Group.Title) + (item.Group.Collapsed ? ", folded" : "") + ")";
                return name;
            }
            set { }
        }
        public override string Description { get { TabStripItem item = Item; return item == null ? "" : item.Tooltip; } }
        public override AccessibleRole Role { get { return AccessibleRole.PageTab; } }
        public override string DefaultAction { get { return "Switch to this tab"; } }
        public override void DoDefaultAction() { _strip.SelectedIndex = _index; }
        public override AccessibleObject Parent { get { return _parent; } }
        public override AccessibleStates State
        {
            get
            {
                AccessibleStates s = AccessibleStates.Selectable | AccessibleStates.Focusable;
                if (_strip.SelectedIndex == _index) s |= AccessibleStates.Selected | AccessibleStates.Focused;
                return s;
            }
        }
        public override Rectangle Bounds
        {
            get { TabStripItem item = Item; return item == null ? Rectangle.Empty : _strip.RectangleToScreen(item.Bounds); }
        }
        public override void Select(AccessibleSelection flags)
        {
            if ((flags & (AccessibleSelection.TakeSelection | AccessibleSelection.TakeFocus)) != 0) _strip.SelectedIndex = _index;
        }
        public override AccessibleObject Navigate(AccessibleNavigation direction)
        {
            switch (direction)
            {
                case AccessibleNavigation.Next: return _parent.GetChild(_index + 1);
                case AccessibleNavigation.Previous: return _parent.GetChild(_index - 1);
                default: return base.Navigate(direction);
            }
        }
    }

    internal sealed class NewTabAccessible : AccessibleObject
    {
        private readonly TabStripAccessible _parent;
        private readonly TabStrip _strip;
        private readonly int _index;

        public NewTabAccessible(TabStripAccessible parent, TabStrip strip, int index) { _parent = parent; _strip = strip; _index = index; }

        public override string Name { get { return "New connection"; } set { } }
        public override AccessibleRole Role { get { return AccessibleRole.PushButton; } }
        public override string DefaultAction { get { return "Press"; } }
        public override void DoDefaultAction() { _strip.RequestNewTab(); }
        public override AccessibleObject Parent { get { return _parent; } }
        public override AccessibleStates State { get { return AccessibleStates.Focusable; } }
        public override Rectangle Bounds { get { return _strip.RectangleToScreen(_strip.AccessibleNewTabBounds()); } }
        public override AccessibleObject Navigate(AccessibleNavigation direction)
        {
            if (direction == AccessibleNavigation.Previous) return _parent.GetChild(_index - 1);
            return base.Navigate(direction);
        }
    }

    // =========================================================================
    // Terminal
    // =========================================================================

    internal sealed class TerminalAccessible : Control.ControlAccessibleObject
    {
        private readonly TerminalControl _term;

        public TerminalAccessible(TerminalControl owner) : base(owner) { _term = owner; }

        // A terminal is read as text: a reader asks for the Value and gets what is on the screen now.
        public override AccessibleRole Role { get { return AccessibleRole.Text; } }

        public override string Name
        {
            get { return string.IsNullOrEmpty(base.Name) ? "Terminal" : base.Name; }
            set { base.Name = value; }
        }

        public override string Help
        {
            get { return "The text of the connection. Type to send keys to the device; Ctrl+Shift+P opens the command palette."; }
        }

        public override string Value
        {
            get
            {
                try
                {
                    lock (_term.SyncRoot)
                    {
                    PSTerm.Vt.ScreenBuffer screen = _term.Terminal.Screen;
                    StringBuilder sb = new StringBuilder();
                    int rows = screen.Rows;
                    int first = screen.HistoryCount;
                    // Trailing empty rows are not part of what is shown.
                    int last = rows - 1;
                    while (last >= 0 && screen.GetLineText(first + last).TrimEnd().Length == 0) last--;
                    for (int r = 0; r <= last; r++)
                    {
                        if (r > 0) sb.Append('\n');
                        sb.Append(screen.GetLineText(first + r).TrimEnd());
                        if (sb.Length > 60000) break;
                    }
                    return sb.ToString();
                    }
                }
                catch (Exception) { return ""; }
            }
            set { }
        }

        public override AccessibleStates State
        {
            get
            {
                AccessibleStates s = AccessibleStates.Focusable;
                if (_term.Focused) s |= AccessibleStates.Focused;
                // At a password prompt the reader must not speak the keys typed (the device does not echo them).
                if (_term.AtPasswordPrompt()) s |= AccessibleStates.Protected;
                // The terminal is typed into, so it is not read-only; the state a reader should know is whether it is connected.
                return s;
            }
        }
    }

    // =========================================================================
    // Announcing new output
    // =========================================================================

    internal static class UiaNotification
    {
        [DllImport("UIAutomationCore.dll")]
        private static extern bool UiaClientsAreListening();

        [DllImport("UIAutomationCore.dll")]
        private static extern int UiaHostProviderFromHwnd(IntPtr hwnd, out IntPtr provider);

        [DllImport("UIAutomationCore.dll")]
        private static extern int UiaRaiseNotificationEvent(IntPtr provider, int kind, int processing,
            [MarshalAs(UnmanagedType.BStr)] string displayString, [MarshalAs(UnmanagedType.BStr)] string activityId);

        /// <summary>Hand a text to whatever screen reader listens. Does nothing without one, or before Windows 10 1709.</summary>
        public static void Raise(IntPtr hwnd, string text)
        {
            try
            {
                if (!UiaClientsAreListening()) return;
                IntPtr provider;
                if (UiaHostProviderFromHwnd(hwnd, out provider) != 0 || provider == IntPtr.Zero) return;
                // 4 = Other, 2 = all of them are read, one after the other.
                try { UiaRaiseNotificationEvent(provider, 4, 2, text, "PSTerm.TerminalOutput"); }
                finally { Marshal.Release(provider); }
            }
            catch (EntryPointNotFoundException) { }
            catch (DllNotFoundException) { }
        }
    }
}
