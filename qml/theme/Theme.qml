pragma Singleton
import QtQuick
import Quickshell
import Quickshell.Io

QtObject {
    id: root

    readonly property string homeDir: Quickshell.env("HOME")
    readonly property string omarchyStateDir: {
        var xdgState = Quickshell.env("XDG_STATE_HOME")
        var base = (xdgState && xdgState.length > 0) ? xdgState : (homeDir + "/.local/state")
        return base + "/omarchy/current"
    }

    property string themeName: "monotone"
    property bool isDarkTheme: true

    // Dynamic Color Palette
    property color bgDark: "#0a0a0a"
    property color bgBase: "#111111"
    property color bgSurface: "#1a1a1a"
    property color bgCard: "#222222"
    property color bgCardHover: "#2c2c2c"
    property color border: "#333333"
    property color borderLight: "#444444"

    property color textMain: "#e5e5e5"
    property color textMuted: "#888888"
    property color textDim: "#555555"

    property color accent: "#b8b8b8"
    property color accentHover: "#cccccc"
    property color accentSuccess: "#a6da95"
    property color accentWarning: "#eed49f"
    property color accentDanger: "#ed8796"

    readonly property int radiusSm: 4
    readonly property int radiusMd: 8
    readonly property int radiusLg: 12

    readonly property string fontFamily: "JetBrainsMono Nerd Font"
    readonly property string monoFont: "JetBrainsMono Nerd Font"
    readonly property string iconFont: "JetBrainsMono Nerd Font"

    // Themeable Monochrome Icons (Unicode Font Glyph Standard - Zero Emoji Policy)
    readonly property string iconShield: "\uf132"
    readonly property string iconShieldCheck: "\uf3ed"
    readonly property string iconCheck: "\uf00c"
    readonly property string iconTimes: "\uf00d"
    readonly property string iconRefresh: "\uf021"
    readonly property string iconPause: "\uf04c"
    readonly property string iconPlay: "\uf04b"
    readonly property string iconLock: "\uf023"
    readonly property string iconBrain: "\uf5dc"
    readonly property string iconServer: "\uf233"
    readonly property string iconFilter: "\uf0b0"
    readonly property string iconPlus: "\uf067"
    readonly property string iconTrash: "\uf1f8"
    readonly property string iconSearch: "\uf002"
    readonly property string iconPulse: "\uf21e"
    readonly property string iconExternal: "\uf08e"

    property string lastLoadedRaw: ""

    function safeColor(value, fallback) {
        try {
            if (value !== undefined && value !== null && String(value).trim() !== "") {
                var c = Qt.color(value)
                if (c && !isNaN(c.r) && !isNaN(c.g) && !isNaN(c.b)) return c
            }
        } catch (e) {}
        return Qt.color(fallback)
    }

    function loadColors(raw) {
        if (!raw || raw.trim().length === 0 || raw === lastLoadedRaw) return
        lastLoadedRaw = raw

        var dict = {}
        var lines = String(raw).split("\n")
        for (var i = 0; i < lines.length; i++) {
            var line = lines[i].trim()
            if (!line || line.charAt(0) === '#') continue
            var match = line.match(/^([A-Za-z0-9_-]+)\s*=\s*["']?([^"'\r\n]+?)["']?\s*(?:#.*)?$/)
            if (match) {
                dict[match[1].toLowerCase()] = match[2].trim()
            }
        }

        var rawBase = dict["background"] || dict["bg"] || ""
        if (dict["mode"]) {
            root.isDarkTheme = (String(dict["mode"]).toLowerCase() !== "light")
        } else if (rawBase !== "") {
            var probeC = safeColor(rawBase, "#111111")
            var lum = 0.2126 * probeC.r + 0.7152 * probeC.g + 0.0722 * probeC.b
            root.isDarkTheme = (lum < 0.5)
        } else {
            root.isDarkTheme = true
        }

        var baseC = safeColor(rawBase, root.isDarkTheme ? "#111111" : "#f5f5f5")
        var fgC = safeColor(dict["foreground"] || dict["fg"], root.isDarkTheme ? "#e5e5e5" : "#1a1a1a")
        var accC = safeColor(dict["accent"] || dict["color4"] || dict["color6"], "#b8b8b8")
        var selRaw = dict["selection"] || dict["selection_background"] || ""
        var selC = selRaw ? safeColor(selRaw, baseC) : baseC
        var mutRaw = dict["muted"] || dict["color8"] || ""
        var hasMut = mutRaw !== ""
        var mutC = hasMut ? safeColor(mutRaw, fgC) : Qt.rgba(fgC.r, fgC.g, fgC.b, 0.2)
        var darkBgC = dict["dark_background"] ? safeColor(dict["dark_background"], Qt.darker(baseC, 1.25)) : Qt.darker(baseC, 1.25)
        var lightBgC = dict["lighter_background"] ? safeColor(dict["lighter_background"], (selRaw ? selC : Qt.lighter(baseC, 1.3))) : (selRaw ? selC : Qt.lighter(baseC, 1.3))
        var brightFgC = dict["bright_foreground"] ? safeColor(dict["bright_foreground"], fgC) : fgC

        root.bgBase = baseC

        if (root.isDarkTheme) {
            root.bgDark = darkBgC
            root.bgSurface = lightBgC
            root.bgCard = (selRaw && selC !== baseC) ? selC : Qt.lighter(baseC, 1.5)
            root.bgCardHover = Qt.lighter(root.bgCard, 1.15)
            root.border = hasMut ? mutC : Qt.rgba(fgC.r, fgC.g, fgC.b, 0.2)
            root.borderLight = Qt.rgba(accC.r, accC.g, accC.b, 0.35)
            root.textMain = brightFgC
            root.textMuted = Qt.rgba(fgC.r, fgC.g, fgC.b, 0.85)
            root.textDim = Qt.rgba(fgC.r, fgC.g, fgC.b, 0.68)
        } else {
            root.bgDark = Qt.darker(baseC, 1.08)
            root.bgSurface = Qt.lighter(baseC, 1.02)
            root.bgCard = Qt.darker(baseC, 1.04)
            root.bgCardHover = Qt.darker(root.bgCard, 1.06)
            root.border = hasMut ? mutC : Qt.rgba(fgC.r, fgC.g, fgC.b, 0.2)
            root.borderLight = Qt.rgba(accC.r, accC.g, accC.b, 0.35)
            root.textMain = brightFgC
            root.textMuted = Qt.rgba(fgC.r, fgC.g, fgC.b, 0.85)
            root.textDim = Qt.rgba(fgC.r, fgC.g, fgC.b, 0.68)
        }

        root.accent = accC
        root.accentHover = Qt.lighter(accC, 1.15)
        root.accentSuccess = safeColor(dict["bright_green"] || dict["green"], "#a6da95")
        root.accentWarning = safeColor(dict["yellow"] || dict["bright_yellow"], "#eed49f")
        root.accentDanger = safeColor(dict["red"] || dict["bright_red"], "#ed8796")
    }

    property FileView colorsFile: FileView {
        id: colorsFile
        path: root.omarchyStateDir + "/theme/colors.toml"
        watchChanges: true
        printErrors: false
        onLoaded: root.loadColors(text())
        onFileChanged: reload()
    }

    property FileView themeNameFile: FileView {
        id: themeNameFile
        path: root.omarchyStateDir + "/theme.name"
        watchChanges: true
        printErrors: false
        onLoaded: {
            var n = text().trim()
            if (n.length > 0 && n !== root.themeName) {
                root.themeName = n
                root.lastLoadedRaw = ""
                colorsFile.reload()
            }
        }
        onFileChanged: {
            reload()
            root.lastLoadedRaw = ""
            colorsFile.reload()
        }
    }
}
