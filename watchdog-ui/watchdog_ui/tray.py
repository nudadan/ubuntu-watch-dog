"""Native Ubuntu/GNOME Top-Bar System Tray icon via D-Bus StatusNotifierItem + DBusMenu.

Works natively with GTK4/Libadwaita and Ubuntu's AppIndicators GNOME Shell extension
with zero GTK3 conflicts and zero external dependencies.
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Optional

from gi.repository import Gio, GLib

from .autostart import APP_ID, get_icon_theme_dir

SNI_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewOverlayIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
  </interface>
</node>
"""

DBUSMENU_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <signal name="ItemsPropertiesUpdated">
      <arg name="updatedProps" type="a(ia{sv})"/>
      <arg name="removedProps" type="a(ias)"/>
    </signal>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
  </interface>
</node>
"""

SNI_OBJECT_PATH = "/StatusNotifierItem"
MENU_OBJECT_PATH = "/MenuBar"

# Menu item IDs
ID_STATUS_HEADER = 1
ID_SEP_1 = 2
ID_TOGGLE_WINDOW = 3
ID_SEP_2 = 4
ID_MODE_AUTOPILOT = 10
ID_MODE_SMARTGUARD = 11
ID_MODE_INTERACTIVE = 12
ID_MODE_MONITOR = 13
ID_MODE_PAUSED = 14
ID_SEP_3 = 20
ID_QUIT = 21


class WatchDogTray:
    """Exports WatchDog as a native GNOME/Ubuntu top-bar AppIndicator (StatusNotifierItem)."""

    def __init__(
        self,
        on_toggle_window: Callable[[], None],
        on_set_mode: Callable[[str], None],
        on_quit: Callable[[], None],
        is_window_visible: Callable[[], bool],
    ) -> None:
        self._on_toggle_window = on_toggle_window
        self._on_set_mode = on_set_mode
        self._on_quit = on_quit
        self._is_window_visible = is_window_visible

        self._bus: Optional[Gio.DBusConnection] = None
        self._bus_name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        self._owner_id: int = 0
        self._sni_reg_id: int = 0
        self._menu_reg_id: int = 0
        self._watcher_sub_id: int = 0
        self._revision: int = 1
        self._active = False

        self._status_text = "WatchDog — Menghubungkan..."
        self._current_mode = "auto_pilot"
        self._last_dbus_notify = 0.0
        self._icon_theme_path = str(get_icon_theme_dir() / "hicolor" / "scalable" / "apps")

    @property
    def active(self) -> bool:
        return self._active

    def start(self) -> bool:
        try:
            self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error:
            return False

        sni_info = Gio.DBusNodeInfo.new_for_xml(SNI_XML).interfaces[0]
        menu_info = Gio.DBusNodeInfo.new_for_xml(DBUSMENU_XML).interfaces[0]

        self._sni_reg_id = self._bus.register_object(
            SNI_OBJECT_PATH,
            sni_info,
            self._handle_sni_method,
            self._handle_sni_get_prop,
            None,
        )
        self._menu_reg_id = self._bus.register_object(
            MENU_OBJECT_PATH,
            menu_info,
            self._handle_menu_method,
            self._handle_menu_get_prop,
            None,
        )

        self._owner_id = Gio.bus_own_name_on_connection(
            self._bus,
            self._bus_name,
            Gio.BusNameOwnerFlags.NONE,
            self._on_name_acquired,
            None,
        )

        # Re-register automatically if GNOME Shell / StatusNotifierWatcher restarts
        self._watcher_sub_id = self._bus.signal_subscribe(
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus",
            "org.kde.StatusNotifierWatcher",
            Gio.DBusSignalFlags.NONE,
            self._on_watcher_owner_changed,
        )
        return True

    def stop(self) -> None:
        if self._bus is None:
            return
        if self._watcher_sub_id:
            self._bus.signal_unsubscribe(self._watcher_sub_id)
            self._watcher_sub_id = 0
        if self._sni_reg_id:
            self._bus.unregister_object(self._sni_reg_id)
            self._sni_reg_id = 0
        if self._menu_reg_id:
            self._bus.unregister_object(self._menu_reg_id)
            self._menu_reg_id = 0
        if self._owner_id:
            Gio.bus_unown_name(self._owner_id)
            self._owner_id = 0
        self._active = False

    def _on_name_acquired(self, _conn: Gio.DBusConnection, _name: str) -> None:
        self._register_with_watcher()

    def _on_watcher_owner_changed(
        self,
        _conn: Gio.DBusConnection,
        _sender: str,
        _path: str,
        _iface: str,
        _signal: str,
        params: GLib.Variant,
    ) -> None:
        _name, _old_owner, new_owner = params.unpack()
        if new_owner:
            self._register_with_watcher()

    def _register_with_watcher(self) -> None:
        if self._bus is None:
            return
        try:
            self._bus.call(
                "org.kde.StatusNotifierWatcher",
                "/StatusNotifierWatcher",
                "org.kde.StatusNotifierWatcher",
                "RegisterStatusNotifierItem",
                GLib.Variant("(s)", (self._bus_name,)),
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
                self._on_register_done,
            )
        except GLib.Error:
            self._active = False

    def _on_register_done(self, source: Gio.DBusConnection, res: Gio.AsyncResult) -> None:
        try:
            source.call_finish(res)
            self._active = True
        except GLib.Error:
            self._active = False

    def update_state(self, status_text: str, current_mode: str) -> None:
        mode_changed = current_mode != self._current_mode
        text_changed = status_text != self._status_text
        self._status_text = status_text
        self._current_mode = current_mode
        if not mode_changed and not text_changed:
            return
        now = time.monotonic()
        # Throttle routine counter updates to at most once every 2.5s so GNOME Shell stays snappy
        if mode_changed or (now - self._last_dbus_notify) >= 2.5:
            self._last_dbus_notify = now
            self.notify_menu_updated()

    def notify_menu_updated(self) -> None:
        if self._bus is None or not self._active:
            return
        self._revision += 1
        try:
            self._bus.emit_signal(
                None,
                MENU_OBJECT_PATH,
                "com.canonical.dbusmenu",
                "LayoutUpdated",
                GLib.Variant("(ui)", (self._revision, 0)),
            )
            self._bus.emit_signal(
                None,
                SNI_OBJECT_PATH,
                "org.kde.StatusNotifierItem",
                "NewToolTip",
                None,
            )
        except GLib.Error:
            pass

    # ------------------------------------------------------------------ SNI Handlers

    def _handle_sni_method(
        self,
        _conn: Gio.DBusConnection,
        _sender: str,
        _path: str,
        _iface: str,
        method: str,
        _params: GLib.Variant,
        invocation: Gio.DBusMethodInvocation,
    ) -> None:
        if method in ("Activate", "SecondaryActivate"):
            GLib.idle_add(self._on_toggle_window)
        invocation.return_value(None)

    def _handle_sni_get_prop(
        self,
        _conn: Gio.DBusConnection,
        _sender: str,
        _path: str,
        _iface: str,
        prop: str,
    ) -> Optional[GLib.Variant]:
        if prop == "Category":
            return GLib.Variant("s", "SystemServices")
        if prop == "Id":
            return GLib.Variant("s", "watchdog-firewall")
        if prop == "Title":
            return GLib.Variant("s", "WatchDog Firewall")
        if prop == "Status":
            return GLib.Variant("s", "Active")
        if prop == "WindowId":
            return GLib.Variant("i", 0)
        if prop == "IconName":
            return GLib.Variant("s", APP_ID)
        if prop == "IconThemePath":
            return GLib.Variant("s", self._icon_theme_path)
        if prop in ("OverlayIconName", "AttentionIconName"):
            return GLib.Variant("s", "")
        if prop == "ItemIsMenu":
            return GLib.Variant("b", False)
        if prop == "Menu":
            return GLib.Variant("o", MENU_OBJECT_PATH)
        if prop == "ToolTip":
            return GLib.Variant(
                "(sa(iiay)ss)",
                (APP_ID, [], "WatchDog Firewall", self._status_text),
            )
        return None

    # ------------------------------------------------------------------ DBusMenu Handlers

    def _build_menu_items(self) -> dict[int, dict[str, GLib.Variant]]:
        visible = self._is_window_visible()
        toggle_label = "Sembunyikan ke Systray" if visible else "Buka WatchDog Dashboard"

        def mode_item(label: str, key: str) -> dict[str, GLib.Variant]:
            return {
                "label": GLib.Variant("s", label),
                "enabled": GLib.Variant("b", True),
                "visible": GLib.Variant("b", True),
                "toggle-type": GLib.Variant("s", "radio"),
                "toggle-state": GLib.Variant("i", 1 if self._current_mode == key else 0),
            }

        return {
            ID_STATUS_HEADER: {
                "label": GLib.Variant("s", self._status_text),
                "enabled": GLib.Variant("b", False),
                "visible": GLib.Variant("b", True),
            },
            ID_SEP_1: {"type": GLib.Variant("s", "separator"), "visible": GLib.Variant("b", True)},
            ID_TOGGLE_WINDOW: {
                "label": GLib.Variant("s", toggle_label),
                "enabled": GLib.Variant("b", True),
                "visible": GLib.Variant("b", True),
            },
            ID_SEP_2: {"type": GLib.Variant("s", "separator"), "visible": GLib.Variant("b", True)},
            ID_MODE_AUTOPILOT: mode_item("Mode: Auto-Pilot (Cerdas)", "auto_pilot"),
            ID_MODE_SMARTGUARD: mode_item("Mode: Smart Guard (Seimbang)", "smart_guard"),
            ID_MODE_INTERACTIVE: mode_item("Mode: Interaktif Penuh (Ketat)", "interactive"),
            ID_MODE_MONITOR: mode_item("Mode: Monitor (Audit)", "monitor"),
            ID_MODE_PAUSED: mode_item("Mode: Jeda (Paused)", "paused"),
            ID_SEP_3: {"type": GLib.Variant("s", "separator"), "visible": GLib.Variant("b", True)},
            ID_QUIT: {
                "label": GLib.Variant("s", "Keluar dari WatchDog UI"),
                "enabled": GLib.Variant("b", True),
                "visible": GLib.Variant("b", True),
            },
        }

    def _layout_tuple(self, parent_id: int) -> tuple[int, dict[str, GLib.Variant], list[GLib.Variant]]:
        items = self._build_menu_items()
        ordered_ids = [
            ID_STATUS_HEADER,
            ID_SEP_1,
            ID_TOGGLE_WINDOW,
            ID_SEP_2,
            ID_MODE_AUTOPILOT,
            ID_MODE_SMARTGUARD,
            ID_MODE_INTERACTIVE,
            ID_MODE_MONITOR,
            ID_MODE_PAUSED,
            ID_SEP_3,
            ID_QUIT,
        ]
        if parent_id == 0:
            children = [
                GLib.Variant("(ia{sv}av)", (item_id, items[item_id], []))
                for item_id in ordered_ids
            ]
            root_props = {"children-display": GLib.Variant("s", "submenu")}
            return (0, root_props, children)
        props = items.get(parent_id, {})
        return (parent_id, props, [])

    def _handle_menu_method(
        self,
        _conn: Gio.DBusConnection,
        _sender: str,
        _path: str,
        _iface: str,
        method: str,
        params: GLib.Variant,
        invocation: Gio.DBusMethodInvocation,
    ) -> None:
        if method == "GetLayout":
            parent_id, _depth, _props = params.unpack()
            layout = self._layout_tuple(parent_id)
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (self._revision, layout)))
            return

        if method == "GetGroupProperties":
            ids, _prop_names = params.unpack()
            items = self._build_menu_items()
            out = [(i, items[i]) for i in ids if i in items]
            invocation.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
            return

        if method == "GetProperty":
            item_id, name = params.unpack()
            items = self._build_menu_items()
            val = items.get(item_id, {}).get(name, GLib.Variant("s", ""))
            invocation.return_value(GLib.Variant("(v)", (val,)))
            return

        if method == "Event":
            item_id, event_id, _data, _ts = params.unpack()
            if event_id == "clicked":
                self._dispatch_menu_click(item_id)
            invocation.return_value(None)
            return

        if method == "EventGroup":
            events = params.unpack()[0]
            for item_id, event_id, _data, _ts in events:
                if event_id == "clicked":
                    self._dispatch_menu_click(item_id)
            invocation.return_value(GLib.Variant("(ai)", ([],)))
            return

        if method == "AboutToShow":
            invocation.return_value(GLib.Variant("(b)", (True,)))
            return

        if method == "AboutToShowGroup":
            invocation.return_value(GLib.Variant("(aiai)", ([], [])))
            return

        invocation.return_value(None)

    def _handle_menu_get_prop(
        self,
        _conn: Gio.DBusConnection,
        _sender: str,
        _path: str,
        _iface: str,
        prop: str,
    ) -> Optional[GLib.Variant]:
        if prop == "Version":
            return GLib.Variant("u", 3)
        if prop == "TextDirection":
            return GLib.Variant("s", "ltr")
        if prop == "Status":
            return GLib.Variant("s", "normal")
        if prop == "IconThemePath":
            return GLib.Variant("as", [self._icon_theme_path])
        return None

    def _dispatch_menu_click(self, item_id: int) -> None:
        if item_id == ID_TOGGLE_WINDOW:
            GLib.idle_add(self._on_toggle_window)
        elif item_id == ID_MODE_AUTOPILOT:
            GLib.idle_add(self._on_set_mode, "auto_pilot")
        elif item_id == ID_MODE_SMARTGUARD:
            GLib.idle_add(self._on_set_mode, "smart_guard")
        elif item_id == ID_MODE_INTERACTIVE:
            GLib.idle_add(self._on_set_mode, "interactive")
        elif item_id == ID_MODE_MONITOR:
            GLib.idle_add(self._on_set_mode, "monitor")
        elif item_id == ID_MODE_PAUSED:
            GLib.idle_add(self._on_set_mode, "paused")
        elif item_id == ID_QUIT:
            GLib.idle_add(self._on_quit)
