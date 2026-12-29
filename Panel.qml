import QtQuick
import QtQuick.Layouts
import QtQuick.Controls
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "qml"

Panel {
  id: root
  moduleName: "ozdil.omablock"
  ipcTarget: "ozdil.omablock"
  manageIpc: false

  readonly property bool vertical: bar ? bar.vertical === true : false
  readonly property real barSize: {
    if (bar) {
      var measured = root.vertical ? bar.width : bar.height
      if (measured > 0) return measured
    }
    if (typeof Style !== "undefined" && Style.bar) {
      if (Style.bar.size > 0) return Style.bar.size
      if (Style.bar.height > 0) return Style.bar.height
    }
    return 28
  }

  implicitWidth: root.vertical ? root.barSize : button.implicitWidth
  implicitHeight: root.vertical ? Math.max(button.implicitHeight, root.barSize) : root.barSize

  // State properties
  property bool statusLoaded: false
  property string statusError: ""
  property bool isEnabled: false
  property int activeRules: 0
  property int totalRules: 0
  property bool systemHostsActive: false

  property string blockingLevel: "aggressive"
  property bool catAds: true
  property bool catTelemetry: true
  property bool catMalware: true
  property bool catSocial: false
  property bool catPopups: true

  property int countAds: 0
  property int countTelemetry: 0
  property int countMalware: 0
  property int countSocial: 0
  property int countPopups: 0

  property var whitelist: []
  property var blacklist: []
  property string lastUpdated: "Built-in Curated v1.0"
  property int pauseRemainingSecs: 0
  property bool dohPrevention: false
  property bool aiProtection: true
  property bool kernelEnforcement: false
  property bool kernelActive: false
  property int kernelRuleCount: 0

  property bool isTesting: false
  property bool isUpdating: false
  property bool testSuccess: false
  property string testMessage: ""
  property real testLatency: 0.0

  property string toastMsg: ""
  property bool showAboutModal: false
  readonly property string manifestPath: decodeURIComponent(Qt.resolvedUrl("manifest.json").toString().replace(/^file:\/\//, ""))
  readonly property string manifestFallbackPath: {
    var xdgConfig = Quickshell.env("XDG_CONFIG_HOME")
    if (xdgConfig && xdgConfig.length > 0) {
      return xdgConfig + "/omarchy/plugins/ozdil.omablock/manifest.json"
    }
    var home = Quickshell.env("HOME")
    return (home && home.length > 0) ? (home + "/.config/omarchy/plugins/ozdil.omablock/manifest.json") : ""
  }

  property string pluginName: "OmaBlock"
  property string pluginVersion: "1.6.0"
  property string pluginDescription: "Zero-latency system-wide adblocker, DNS/hosts privacy shield, and OmaBlock Shield Bridge for Chromium on Omarchy Linux."
  property string pluginAuthor: "Ozan Özdil (ozdil)"
  property string pluginLicense: "MIT"
  property bool pluginVerified: false

  function loadManifest(rawJson) {
    try {
      if (!rawJson || String(rawJson).trim() === "") return
      var parsed = JSON.parse(rawJson)
      if (parsed.name) root.pluginName = String(parsed.name)
      if (parsed.version) root.pluginVersion = String(parsed.version)
      if (parsed.description) root.pluginDescription = String(parsed.description)
      if (parsed.author) root.pluginAuthor = String(parsed.author)
      if (parsed.license) root.pluginLicense = String(parsed.license)
      if (parsed.verified !== undefined) root.pluginVerified = parsed.verified === true
    } catch (e) {}
  }

  // ---- Theme tokens (never hardcode surface/text hex values)
  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color warning: ("warning" in Commons.Color && Commons.Color.warning) ? Commons.Color.warning : Commons.Color.accent
  // Theme-agnostic semantic text tiers derived from foreground via alpha so
  // contrast holds across both dark and light themes.
  readonly property color textPrimary: foreground
  readonly property color textSecondary: Util.alpha(foreground, 0.85)
  readonly property color textTertiary: Util.alpha(foreground, 0.65)
  readonly property color subtleFill: Util.alpha(foreground, 0.06)
  readonly property color hoverFill: bar ? Style.hoverFillFor(bar.foreground, Commons.Color.accent) : Util.alpha(foreground, 0.08)
  readonly property color selectedFill: bar ? Style.selectedFillFor(bar.foreground, Commons.Color.accent) : Util.alpha(accent, 0.16)
  readonly property color overlayBackground: Util.alpha(Commons.Color.popups.background, 0.97)
  readonly property string fontFamily: (bar && bar.fontFamily) || Style.font.family
  readonly property color barIconColor: {
    if (root.statusLoaded && root.isEnabled && !root.systemHostsActive && root.pauseRemainingSecs === 0) {
      return root.urgent
    }
    if (root.statusLoaded && !root.isEnabled) {
      return Util.alpha(root.barForeground, 0.55)
    }
    return root.barForeground
  }

  function safeOpenUrl(rawUrl) {
    var s = String(rawUrl || "").trim()
    if (!/^https:\/\/[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?(?:[/?#][^\s\x00-\x1f]*)?$/.test(s)) {
      return false
    }
    var authority = s.slice(8).split(/[/?#]/)[0]
    if (authority.indexOf("@") !== -1) return false
    Qt.openUrlExternally(s)
    return true
  }

  onOpenedChanged: {
    if (root.opened) {
      root.showAboutModal = false
      root.refresh()
      Qt.callLater(function() {
        if (root.opened && !domainInput.activeFocus) keyCatcher.forceActiveFocus()
      })
    } else {
      root.showAboutModal = false
    }
  }

  function resolveEnginePath() {
    return decodeURIComponent(Qt.resolvedUrl("omablock-engine").toString().replace(/^file:\/\//, ""))
  }

  function showToast(msg) {
    root.toastMsg = msg
    toastTimer.restart()
  }

  function refresh() {
    engine.refresh()
  }

  function runAction(cmd, okMsg) {
    engine.runAction(cmd, okMsg)
  }

  // okMsg is shown only after the engine exits 0, so a rejected domain or a failed
  // privileged sync no longer reports success.
  function reportAction(exitCode, okMsg) {
    if (exitCode === 0) {
      if (okMsg) root.showToast(okMsg)
    } else if (exitCode === 2) {
      root.showToast("Rejected: invalid domain or option")
    } else if (exitCode === 4) {
      root.showToast("Saved. Install the system helper (makepkg -si) to apply it")
    } else {
      root.showToast("Action failed (code " + exitCode + ")")
    }
  }

  function setBlockingLevel(lvl) {
    var label = lvl === "ultimate" ? "Ultimate (Anti-Popup)" : (lvl === "aggressive" ? "Aggressive" : "Standard")
    root.runAction([root.resolveEnginePath(), "--set-level", lvl], "Blocking level: " + label)
  }

  function pauseShield(minutes) {
    root.runAction([root.resolveEnginePath(), "--pause", String(minutes)], "Shield paused for " + minutes + " minutes")
  }

  function resumeShield() {
    root.runAction([root.resolveEnginePath(), "--resume"], "Shield protection resumed")
  }

  function toggleDohGuard() {
    root.runAction([root.resolveEnginePath(), "--toggle-doh-guard"])
  }

  function toggleAi() {
    root.runAction([root.resolveEnginePath(), "--toggle-ai"])
  }

  function toggleKernel() {
    root.runAction([root.resolveEnginePath(), "--toggle-kernel"])
  }

  function formatRemaining(secs) {
    var m = Math.floor(secs / 60)
    var s = secs % 60
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s
  }

  function toggleMaster() {
    root.runAction([root.resolveEnginePath(), "--toggle"])
  }

  function toggleCategory(cat) {
    root.runAction([root.resolveEnginePath(), "--toggle-category", cat])
  }

  function runTest() {
    if (root.isTesting) return
    root.isTesting = true
    testProc.command = [root.resolveEnginePath(), "--test"]
    testProc.running = true
  }

  function updateBlocklists() {
    if (root.isUpdating) return
    root.isUpdating = true
    showToast("Updating blocklists from servers...")
    updateProc.command = [root.resolveEnginePath(), "--update"]
    updateProc.running = true
  }

  function flushDns() {
    root.runAction([root.resolveEnginePath(), "--flush"], "Flushed system DNS caches")
  }

  // Same rules as the engine's validate_domain and omablock-hosts-sync's DOMAIN_REGEX, checked before spawning a process
  function isValidDomain(domain) {
    var d = String(domain || "").trim().toLowerCase().replace(/\.+$/, "")
    if (d.length === 0 || d.length > 253 || d.indexOf(".") < 0) return false
    if (d === "localhost" || d === "broadcasthost" || d === "local" || d === "0.0.0.0" || d === "255.255.255.255") return false
    if (/\.(local|localhost|localdomain|lan|internal|arpa|test|invalid)$/.test(d)) return false
    var labels = d.split(".")
    for (var i = 0; i < labels.length; i++) {
      var pattern = (i === labels.length - 1)
        ? /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
        : /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/
      if (!pattern.test(labels[i])) return false
    }
    return true
  }

  function addWhitelist(domain) {
    var d = String(domain || "").trim()
    if (!d) return false
    if (!root.isValidDomain(d)) {
      root.showToast("Invalid domain: " + d)
      return false
    }
    root.runAction([root.resolveEnginePath(), "--whitelist-add", d], "Whitelisted: " + d)
    return true
  }

  function removeWhitelist(domain) {
    if (!domain) return
    root.runAction([root.resolveEnginePath(), "--whitelist-remove", domain], "Removed from whitelist: " + domain)
  }

  function addBlacklist(domain) {
    var d = String(domain || "").trim()
    if (!d) return false
    if (!root.isValidDomain(d)) {
      root.showToast("Invalid domain: " + d)
      return false
    }
    root.runAction([root.resolveEnginePath(), "--blacklist-add", d], "Blocked: " + d)
    return true
  }

  function removeBlacklist(domain) {
    if (!domain) return
    root.runAction([root.resolveEnginePath(), "--blacklist-remove", domain], "Removed from blacklist: " + domain)
  }

  IpcHandler {
    target: "ozdil.omablock"

    function open() { root.open() }
    function close() { root.close() }
    function show() { root.open() }
    function hide() { root.close() }
    function toggle() { root.toggle() }
    function refresh() { root.refresh() }
    function test() { root.runTest() }
    function setLevel(lvl: string) { root.setBlockingLevel(lvl) }
  }

  function applyStatus(d) {
    root.statusLoaded = true
    root.statusError = ""
    root.isEnabled = !!d.enabled
    root.blockingLevel = d.blocking_level || "aggressive"
    root.activeRules = d.active_rules || 0
    root.totalRules = d.total_rules || 0
    root.systemHostsActive = !!d.system_hosts_active

    if (d.categories) {
      root.catAds = !!d.categories.ads
      root.catTelemetry = !!d.categories.telemetry
      root.catMalware = !!d.categories.malware
      root.catSocial = !!d.categories.social
      root.catPopups = !!d.categories.popups
    }

    if (d.category_counts) {
      root.countAds = d.category_counts.ads || 0
      root.countTelemetry = d.category_counts.telemetry || 0
      root.countMalware = d.category_counts.malware || 0
      root.countSocial = d.category_counts.social || 0
      root.countPopups = d.category_counts.popups || 0
    }

    root.whitelist = d.whitelist || []
    root.blacklist = d.blacklist || []
    root.lastUpdated = d.last_updated || "Built-in Curated v1.0"
    root.pauseRemainingSecs = d.pause_remaining_secs || 0
    root.dohPrevention = !!d.doh_prevention
    root.aiProtection = !!d.ai_protection
    root.kernelEnforcement = !!d.kernel_enforcement
    if (d.kernel_status) {
      root.kernelActive = !!(d.kernel_status.is_active || d.kernel_status.active)
      root.kernelRuleCount = d.kernel_status.active_rule_count || d.kernel_status.rule_count || 0
    }

    if (d.last_test) {
      root.testSuccess = !!d.last_test.success
      root.testMessage = d.last_test.message || ""
      root.testLatency = d.last_test.avg_latency_ms || 0.0
    }
  }

  EngineClient {
    id: engine
    statusCommand: [root.resolveEnginePath(), "--json"]
    onStatusReceived: (d) => root.applyStatus(d)
    onStatusError: (msg) => { root.statusError = msg }
    onActionFinished: (exitCode, okMsg) => root.reportAction(exitCode, okMsg)
  }

  Process {
    id: testProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try {
          var cleanText = String(text || "").slice(0, 131072)
          var d = JSON.parse(cleanText)
          root.testSuccess = !!d.success
          root.testMessage = d.message || ""
          root.testLatency = d.avg_latency_ms || 0.0
          root.showToast(d.success ? ("Shield Verified (" + Number(root.testLatency).toFixed(2) + "ms)") : "Verification alert")
        } catch (e) {
          root.testSuccess = false
          root.testMessage = "Verification failed: unreadable engine output"
          root.showToast("Verification failed")
        }
      }
    }
    onExited: {
      root.isTesting = false
      root.refresh()
    }
  }

  Process {
    id: updateProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        // The engine exits 0 even when the download fails; trust its summary line.
        var ok = String(text || "").indexOf("Success: true") !== -1
        root.showToast(ok ? "Blocklists updated successfully" : "Blocklist update failed")
      }
    }
    onExited: {
      root.isUpdating = false
      root.refresh()
    }
  }

  FileView {
    id: manifestWatcher
    path: root.manifestPath
    watchChanges: true
    printErrors: false
    onLoaded: root.loadManifest(text())
    onLoadFailed: {
      if (root.manifestFallbackPath !== "") manifestFallbackWatcher.reload()
    }
    onFileChanged: reload()
  }

  FileView {
    id: manifestFallbackWatcher
    path: root.manifestFallbackPath
    watchChanges: root.manifestFallbackPath !== ""
    printErrors: false
    onLoaded: root.loadManifest(text())
    onFileChanged: {
      if (root.manifestFallbackPath !== "") reload()
    }
  }

  Timer {
    id: toastTimer
    interval: 3500
    onTriggered: root.toastMsg = ""
  }

  Timer {
    id: pauseCountdownTimer
    interval: 1000
    repeat: true
    running: root.pauseRemainingSecs > 0
    onTriggered: {
      if (root.pauseRemainingSecs > 1) {
        root.pauseRemainingSecs -= 1
      } else {
        root.pauseRemainingSecs = 0
        root.refresh()
      }
    }
  }

  Component.onDestruction: {
    engine.stop()
    if (testProc.running) testProc.running = false
    if (updateProc.running) updateProc.running = false
    if (toastTimer.running) toastTimer.running = false
    if (pauseCountdownTimer.running) pauseCountdownTimer.running = false
  }

  Component.onCompleted: refresh()

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: ""
    useActiveColor: false
    foreground: root.barIconColor
    tooltipText: !root.statusLoaded
                 ? (root.statusError !== "" ? ("OmaBlock: " + root.statusError) : "OmaBlock: Loading status…")
                 : (root.pauseRemainingSecs > 0
                    ? ("OmaBlock: Paused (" + root.formatRemaining(root.pauseRemainingSecs) + ")")
                    : (!root.isEnabled
                       ? "OmaBlock: Disabled (Protection Paused)"
                       : (!root.systemHostsActive
                          ? "OmaBlock: Sync Pending (Hosts Not Synced)"
                          : ("OmaBlock: Active (" + root.activeRules.toLocaleString() + " rules)"))))
    onPressed: function(b) {
      root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(500))
    contentHeight: panel.fittedContentHeight(panelColumn.implicitHeight + Style.space(24), Style.space(840))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      blocked: domainInput.activeFocus
      onCloseRequested: {
        if (root.showAboutModal) {
          root.showAboutModal = false
        } else {
          root.close()
        }
      }
      onTabRequested: function(direction) { root.switchPanel(direction) }
      onActivateRequested: {
        if (root.showAboutModal) {
          root.showAboutModal = false
        } else {
          root.toggleMaster()
        }
      }
      onTextKey: function(t) {
        if (root.showAboutModal) {
          if (t === "a" || t === "A") root.showAboutModal = false
          return
        }
        if (t === "r" || t === "R") {
          root.refresh()
        } else if (t === "t" || t === "T") {
          root.runTest()
        } else if (t === "a" || t === "A") {
          root.showAboutModal = true
        } else if (t === "u" || t === "U") {
          root.updateBlocklists()
        }
      }

      ScrollView {
        id: scrollArea
        anchors.fill: parent
        clip: true
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ScrollBar.vertical.policy: panelColumn.implicitHeight > height ? ScrollBar.AsNeeded : ScrollBar.AlwaysOff

        Column {
          id: panelColumn
        width: scrollArea.availableWidth
        spacing: Style.space(12)

        // ---------- Hero Section ----------
        Item {
          width: parent.width
          implicitHeight: Math.max(heroIcon.implicitHeight, heroLabels.implicitHeight, masterToggle.implicitHeight)

          Text {
            id: heroIcon
            textFormat: Text.PlainText
            text: ""
            color: (root.isEnabled && root.systemHostsActive) ? root.accent : (root.statusLoaded && root.isEnabled ? root.warning : root.textSecondary)
            font.family: root.fontFamily
            font.pixelSize: Style.font.display
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
          }

          Column {
            id: heroLabels
            anchors.left: heroIcon.right
            anchors.leftMargin: Style.space(14)
            anchors.right: heroActions.left
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(3)

            RowLayout {
              width: parent.width
              spacing: Style.space(8)

              Text {
                textFormat: Text.PlainText
                text: "OmaBlock"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.title
                font.bold: true
                elide: Text.ElideRight
              }

              // Status pill badge
              BorderSurface {
                Layout.alignment: Qt.AlignVCenter
                radius: Style.cornerRadius
                color: (root.statusLoaded && root.isEnabled && root.systemHostsActive) ? root.selectedFill : "transparent"
                borderSpec: Border.controlSpec((root.statusLoaded && root.isEnabled && root.systemHostsActive) ? "selected" : "normal", root.foreground, root.accent)
                implicitHeight: Style.space(18)
                implicitWidth: statusPillText.implicitWidth + Style.space(12)
                clip: true

                Text {
                  id: statusPillText
                  textFormat: Text.PlainText
                  anchors.centerIn: parent
                  text: !root.statusLoaded
                        ? "LOADING…"
                        : (root.pauseRemainingSecs > 0
                           ? "PAUSED"
                           : (root.isEnabled && root.systemHostsActive
                              ? "ACTIVE • PROTECTED"
                              : (root.isEnabled ? "SYNC PENDING" : "SHIELD DISABLED")))
                  color: (root.statusLoaded && root.isEnabled && root.systemHostsActive)
                         ? root.accent
                         : ((root.statusLoaded && root.isEnabled) ? root.warning : root.textSecondary)
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption - 1
                  font.bold: true
                }
              }

              Item { Layout.fillWidth: true }
            }

            Text {
              textFormat: Text.PlainText
              text: "Kernel-level zero-latency ad and tracker shield"
              color: root.textSecondary
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              elide: Text.ElideRight
              width: parent.width
            }
          }

          Row {
            id: heroActions
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(8)

            Button {
              iconText: "󰋽"
              tooltipText: "About & Imprint"
              bordered: true
              onClicked: root.showAboutModal = !root.showAboutModal
            }

            ToggleSwitch {
              id: masterToggle
              checked: root.isEnabled
              accent: root.accent
              onToggled: root.toggleMaster()
            }
          }
        }

        // ---------- Error / Warning Banner ----------
        BorderSurface {
          width: parent.width
          visible: root.statusError !== ""
          radius: Style.cornerRadius
          color: root.subtleFill
          borderSpec: Border.controlSpec("normal", root.urgent, root.urgent)
          implicitHeight: errBannerLayout.implicitHeight + Style.space(12)
          clip: true

          RowLayout {
            id: errBannerLayout
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(10)
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.urgent
            }

            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: root.statusError
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              color: root.foreground
              elide: Text.ElideRight
            }

            Button {
              implicitHeight: Style.space(24)
              horizontalPadding: Style.space(8)
              bordered: true
              text: "Retry"
              fontSize: Style.font.caption - 1
              onClicked: root.refresh()
            }
          }
        }

        // ---------- Sync Pending Notice ----------
        BorderSurface {
          width: parent.width
          visible: root.statusError === "" && root.statusLoaded && root.isEnabled && !root.systemHostsActive && root.pauseRemainingSecs === 0
          radius: Style.cornerRadius
          color: root.subtleFill
          borderSpec: Border.controlSpec("normal", root.warning, root.warning)
          implicitHeight: syncBannerLayout.implicitHeight + Style.space(12)
          clip: true

          RowLayout {
            id: syncBannerLayout
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(10)
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.warning
            }

            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: "Hosts sinkhole is not active yet. Install the system helper or sync to apply rules."
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              color: root.textSecondary
              wrapMode: Text.WordWrap
            }
          }
        }

        // ---------- Toast Message Banner ----------
        BorderSurface {
          width: parent.width
          visible: root.toastMsg !== ""
          radius: Style.cornerRadius
          color: root.selectedFill
          borderSpec: Border.controlSpec("focus", root.foreground, root.accent)
          implicitHeight: toastRow.implicitHeight + Style.space(12)
          clip: true

          RowLayout {
            id: toastRow
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(10)
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.accent
            }

            Text {
              id: toastLabel
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: root.toastMsg
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              color: root.foreground
              font.bold: true
              wrapMode: Text.Wrap
            }
          }
        }

        // ---------- Paused Countdown Banner ----------
        BorderSurface {
          width: parent.width
          visible: root.pauseRemainingSecs > 0
          radius: Style.cornerRadius
          color: Style.controlFill(false, false, root.foreground, root.accent)
          borderSpec: Border.controlSpec("focus", root.foreground, root.accent)
          implicitHeight: Style.space(42)
          clip: true

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(12)
            anchors.rightMargin: Style.space(8)
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              color: root.warning
            }

            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: "Protection Paused (" + root.formatRemaining(root.pauseRemainingSecs) + ")"
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              color: root.foreground
              font.bold: true
              elide: Text.ElideRight
            }

            Button {
              implicitHeight: Style.space(26)
              horizontalPadding: Style.space(8)
              bordered: true
              text: "Resume"
              fontSize: Style.font.caption - 1
              onClicked: root.resumeShield()
            }
          }
        }

        // ---------- Key Metrics 3-Card Row ----------
        RowLayout {
          width: parent.width
          spacing: Style.space(8)

          // Card 1: Active Rules
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(64)
            radius: Style.cornerRadius
            color: Style.controlFill(false, false, root.foreground, root.accent)
            borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
            clip: true

            Column {
              anchors.centerIn: parent
              width: parent.width - Style.space(10)
              spacing: Style.space(2)

              Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: ""
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  color: root.accent
                }

                Text {
                  textFormat: Text.PlainText
                  text: !root.statusLoaded ? "—" : root.activeRules.toLocaleString()
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  color: root.foreground
                }
              }

              Text {
                textFormat: Text.PlainText
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                elide: Text.ElideRight
                text: "Blocked Rules"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                color: root.textSecondary
              }
            }
          }

          // Card 2: Speed / Latency
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(64)
            radius: Style.cornerRadius
            color: Style.controlFill(false, false, root.foreground, root.accent)
            borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
            clip: true

            Column {
              anchors.centerIn: parent
              width: parent.width - Style.space(10)
              spacing: Style.space(2)

              Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: ""
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  color: root.accent
                }

                Text {
                  textFormat: Text.PlainText
                  text: "< 0.1ms"
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  color: root.foreground
                }
              }

              Text {
                textFormat: Text.PlainText
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                elide: Text.ElideRight
                text: "Sinkhole Latency"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                color: root.textSecondary
              }
            }
          }

          // Card 3: DNS Enforcement
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(64)
            radius: Style.cornerRadius
            color: Style.controlFill(false, false, root.foreground, root.accent)
            borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
            clip: true

            Column {
              anchors.centerIn: parent
              width: parent.width - Style.space(10)
              spacing: Style.space(2)

              Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: "󰒃"
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                  color: (root.isEnabled && root.systemHostsActive) ? root.accent : root.textSecondary
                }

                Text {
                  textFormat: Text.PlainText
                  text: !root.statusLoaded ? "—" : ((root.isEnabled && root.systemHostsActive) ? "Active" : "Standby")
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.subtitle
                  font.bold: true
                  color: root.foreground
                }
              }

              Text {
                textFormat: Text.PlainText
                width: parent.width
                horizontalAlignment: Text.AlignHCenter
                elide: Text.ElideRight
                text: "Enforced DNS"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                color: root.textSecondary
              }
            }
          }
        }

        PanelSeparator {}

        // ---------- Blocking Level Profile Section ----------
        PanelSectionHeader {
          text: "BLOCKING LEVEL"
          fontFamily: root.fontFamily
        }

        RowLayout {
          width: parent.width
          spacing: Style.space(8)

          // 1. Standard
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(38)
            radius: Style.cornerRadius
            color: root.blockingLevel === "standard"
                   ? root.selectedFill
                   : Style.controlFill(false, mouseStd.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(root.blockingLevel === "standard" ? "selected" : (mouseStd.containsMouse ? "hover-cursor" : "normal"), root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseStd
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: root.setBlockingLevel("standard")
            }

            Row {
              anchors.centerIn: parent
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                text: ""
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 2
                color: root.blockingLevel === "standard" ? root.accent : root.textSecondary
              }

              Text {
                textFormat: Text.PlainText
                text: "Standard"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: root.blockingLevel === "standard"
                color: root.blockingLevel === "standard" ? root.foreground : root.textSecondary
              }
            }
          }

          // 2. Aggressive
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(38)
            radius: Style.cornerRadius
            color: root.blockingLevel === "aggressive"
                   ? root.selectedFill
                   : Style.controlFill(false, mouseAgg.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(root.blockingLevel === "aggressive" ? "selected" : (mouseAgg.containsMouse ? "hover-cursor" : "normal"), root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseAgg
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: root.setBlockingLevel("aggressive")
            }

            Row {
              anchors.centerIn: parent
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                text: ""
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 2
                color: root.blockingLevel === "aggressive" ? root.accent : root.textSecondary
              }

              Text {
                textFormat: Text.PlainText
                text: "Aggressive"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: root.blockingLevel === "aggressive"
                color: root.blockingLevel === "aggressive" ? root.foreground : root.textSecondary
              }
            }
          }

          // 3. Ultimate (Anti-Popup)
          BorderSurface {
            Layout.fillWidth: true
            implicitHeight: Style.space(38)
            radius: Style.cornerRadius
            color: root.blockingLevel === "ultimate"
                   ? root.selectedFill
                   : Style.controlFill(false, mouseUlt.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(root.blockingLevel === "ultimate" ? "selected" : (mouseUlt.containsMouse ? "hover-cursor" : "normal"), root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseUlt
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: root.setBlockingLevel("ultimate")
            }

            Row {
              anchors.centerIn: parent
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                text: ""
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 2
                color: root.blockingLevel === "ultimate" ? root.accent : root.textSecondary
              }

              Text {
                textFormat: Text.PlainText
                text: "Ultimate"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: root.blockingLevel === "ultimate"
                color: root.blockingLevel === "ultimate" ? root.foreground : root.textSecondary
              }
            }
          }
        }

        // Level Description Banner
        BorderSurface {
          width: parent.width
          implicitHeight: Style.space(34)
          radius: Style.cornerRadius
          color: Style.controlFill(false, false, root.foreground, root.accent)
          borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
          clip: true

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(10)
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              text: root.blockingLevel === "ultimate" ? "" : (root.blockingLevel === "aggressive" ? "" : "")
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              color: root.accent
            }

            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: root.blockingLevel === "ultimate"
                    ? "Ultimate Shield: Full popup, redirect, telemetry, and tracking block with AI + Kernel filtering."
                    : (root.blockingLevel === "aggressive"
                       ? "Aggressive Shield: Commercial ads, behavioral trackers, popups, and telemetry blocked."
                       : "Standard Shield: Essential ad banners and known malicious software blocked.")
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              color: root.foreground
              elide: Text.ElideRight
            }
          }
        }

        PanelSeparator {}

        // ---------- Protection Categories Section ----------
        PanelSectionHeader {
          text: "PROTECTION CATEGORIES"
          fontFamily: root.fontFamily
        }

        Column {
          width: parent.width
          spacing: Style.space(6)

          // 1. Ads & Banners
          BorderSurface {
            width: parent.width
            implicitHeight: Style.space(48)
            radius: Style.cornerRadius
            color: Style.controlFill(false, mouseAds.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(mouseAds.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseAds
              anchors.fill: parent
              hoverEnabled: true
              onClicked: root.toggleCategory("ads")
            }

            Text {
              textFormat: Text.PlainText
              id: iconAds
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(22)
              horizontalAlignment: Text.AlignHCenter
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.icon
              color: root.catAds ? root.accent : root.textSecondary
            }

            ToggleSwitch {
              id: toggleAds
              anchors.right: parent.right
              anchors.rightMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              checked: root.catAds
              accent: root.accent
              onToggled: root.toggleCategory("ads")
            }

            Column {
              anchors.left: iconAds.right
              anchors.leftMargin: Style.space(10)
              anchors.right: toggleAds.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: "Ads & Commercial Banners"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                textFormat: Text.PlainText
                text: (root.statusLoaded ? root.countAds.toLocaleString() : "—") + " domains • Popups, video ads, syndication"
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                elide: Text.ElideRight
                width: parent.width
              }
            }
          }

          // 2. Telemetry & Tracking
          BorderSurface {
            width: parent.width
            implicitHeight: Style.space(48)
            radius: Style.cornerRadius
            color: Style.controlFill(false, mouseTelem.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(mouseTelem.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseTelem
              anchors.fill: parent
              hoverEnabled: true
              onClicked: root.toggleCategory("telemetry")
            }

            Text {
              textFormat: Text.PlainText
              id: iconTelem
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(22)
              horizontalAlignment: Text.AlignHCenter
              text: "󰈉"
              font.family: root.fontFamily
              font.pixelSize: Style.font.icon
              color: root.catTelemetry ? root.accent : root.textSecondary
            }

            ToggleSwitch {
              id: toggleTelem
              anchors.right: parent.right
              anchors.rightMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              checked: root.catTelemetry
              accent: root.accent
              onToggled: root.toggleCategory("telemetry")
            }

            Column {
              anchors.left: iconTelem.right
              anchors.leftMargin: Style.space(10)
              anchors.right: toggleTelem.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: "Telemetry & Surveillance"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                textFormat: Text.PlainText
                text: (root.statusLoaded ? root.countTelemetry.toLocaleString() : "—") + " domains • OS metrics, analytics, crash logs"
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                elide: Text.ElideRight
                width: parent.width
              }
            }
          }

          // 3. Malware & Phishing
          BorderSurface {
            width: parent.width
            implicitHeight: Style.space(48)
            radius: Style.cornerRadius
            color: Style.controlFill(false, mouseMal.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(mouseMal.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseMal
              anchors.fill: parent
              hoverEnabled: true
              onClicked: root.toggleCategory("malware")
            }

            Text {
              textFormat: Text.PlainText
              id: iconMal
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(22)
              horizontalAlignment: Text.AlignHCenter
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.icon
              color: root.catMalware ? root.accent : root.textSecondary
            }

            ToggleSwitch {
              id: toggleMal
              anchors.right: parent.right
              anchors.rightMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              checked: root.catMalware
              accent: root.accent
              onToggled: root.toggleCategory("malware")
            }

            Column {
              anchors.left: iconMal.right
              anchors.leftMargin: Style.space(10)
              anchors.right: toggleMal.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: "Malware & Phishing"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                textFormat: Text.PlainText
                text: (root.statusLoaded ? root.countMalware.toLocaleString() : "—") + " domains • Scams, botnets, crypto miners"
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                elide: Text.ElideRight
                width: parent.width
              }
            }
          }

          // 4. Social Network Trackers
          BorderSurface {
            width: parent.width
            implicitHeight: Style.space(48)
            radius: Style.cornerRadius
            color: Style.controlFill(false, mouseSoc.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(mouseSoc.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mouseSoc
              anchors.fill: parent
              hoverEnabled: true
              onClicked: root.toggleCategory("social")
            }

            Text {
              textFormat: Text.PlainText
              id: iconSoc
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(22)
              horizontalAlignment: Text.AlignHCenter
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.icon
              color: root.catSocial ? root.accent : root.textSecondary
            }

            ToggleSwitch {
              id: toggleSoc
              anchors.right: parent.right
              anchors.rightMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              checked: root.catSocial
              accent: root.accent
              onToggled: root.toggleCategory("social")
            }

            Column {
              anchors.left: iconSoc.right
              anchors.leftMargin: Style.space(10)
              anchors.right: toggleSoc.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: "Social Network Trackers"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                textFormat: Text.PlainText
                text: (root.statusLoaded ? root.countSocial.toLocaleString() : "—") + " domains • Facebook pixel, TikTok tracking"
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                elide: Text.ElideRight
                width: parent.width
              }
            }
          }

          // 5. Pop-ups & Redirects
          BorderSurface {
            width: parent.width
            implicitHeight: Style.space(48)
            radius: Style.cornerRadius
            color: Style.controlFill(false, mousePopup.containsMouse, root.foreground, root.accent)
            borderSpec: Border.controlSpec(mousePopup.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            MouseArea {
              id: mousePopup
              anchors.fill: parent
              hoverEnabled: true
              onClicked: root.toggleCategory("popups")
            }

            Text {
              textFormat: Text.PlainText
              id: iconPopup
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(22)
              horizontalAlignment: Text.AlignHCenter
              text: ""
              font.family: root.fontFamily
              font.pixelSize: Style.font.icon
              color: root.catPopups ? root.accent : root.textSecondary
            }

            ToggleSwitch {
              id: togglePopup
              anchors.right: parent.right
              anchors.rightMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              checked: root.catPopups
              accent: root.accent
              onToggled: root.toggleCategory("popups")
            }

            Column {
              anchors.left: iconPopup.right
              anchors.leftMargin: Style.space(10)
              anchors.right: togglePopup.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(1)

              Text {
                textFormat: Text.PlainText
                text: "Pop-ups & Unwanted Windows"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                font.bold: true
                elide: Text.ElideRight
                width: parent.width
              }

              Text {
                textFormat: Text.PlainText
                text: (root.statusLoaded ? root.countPopups.toLocaleString() : "—") + " domains • Pop-up, pop-under, redirects"
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                elide: Text.ElideRight
                width: parent.width
              }
            }
          }
        }

        PanelSeparator {}

        // ---------- Verification & Testing Section ----------
        PanelSectionHeader {
          text: "SHIELD VERIFICATION & DIAGNOSTICS"
          fontFamily: root.fontFamily
        }

        BorderSurface {
          width: parent.width
          implicitHeight: Style.space(56)
          radius: Style.cornerRadius
          color: Style.controlFill(false, false, root.foreground, root.accent)
          borderSpec: Border.controlSpec(root.testSuccess ? "selected" : "normal", root.foreground, root.accent)
          clip: true

          Text {
            textFormat: Text.PlainText
            id: diagIcon
            anchors.left: parent.left
            anchors.leftMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            width: Style.space(22)
            horizontalAlignment: Text.AlignHCenter
            text: root.isTesting ? "" : (root.testSuccess ? "" : "")
            font.family: root.fontFamily
            font.pixelSize: Style.font.icon
            color: root.isTesting ? root.foreground : (root.testSuccess ? root.accent : root.warning)
          }

          Column {
            anchors.left: diagIcon.right
            anchors.leftMargin: Style.space(10)
            anchors.right: parent.right
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(1)

            Text {
              textFormat: Text.PlainText
              text: root.isTesting ? "Resolving test ad domains..." : (root.testSuccess ? "Sinkhole Verified & Active" : "Shield Verification Pending")
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
              elide: Text.ElideRight
              width: parent.width
            }

            Text {
              textFormat: Text.PlainText
              text: root.testMessage ? root.testMessage : "Test known ad servers (doubleclick.net, pagead2) for 0.0.0.0 sinkhole."
              color: root.textSecondary
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              elide: Text.ElideRight
              width: parent.width
            }
          }
        }

        // Action Buttons Row
        RowLayout {
          width: parent.width
          spacing: Style.space(8)

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(34)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: root.isTesting ? "" : ""
            text: root.isTesting ? "Testing..." : "Test Shield"
            fontSize: Style.font.caption
            onClicked: root.runTest()
          }

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(34)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: ""
            text: root.isUpdating ? "Updating..." : "Update Lists"
            fontSize: Style.font.caption
            onClicked: root.updateBlocklists()
          }

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(34)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: ""
            text: "Flush DNS"
            fontSize: Style.font.caption
            onClicked: root.flushDns()
          }
        }

        // Quick Pause Buttons Row
        RowLayout {
          width: parent.width
          spacing: Style.space(8)

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: ""
            text: "Pause 5m"
            fontSize: Style.font.caption - 1
            onClicked: root.pauseShield(5)
          }

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: ""
            text: "Pause 15m"
            fontSize: Style.font.caption - 1
            onClicked: root.pauseShield(15)
          }

          Button {
            Layout.fillWidth: true
            implicitHeight: Style.space(30)
            horizontalPadding: Style.space(6)
            bordered: true
            iconText: ""
            text: "Pause 1h"
            fontSize: Style.font.caption - 1
            onClicked: root.pauseShield(60)
          }
        }

        // Browser DoH Guard Toggle Card
        BorderSurface {
          width: parent.width
          implicitHeight: Style.space(48)
          radius: Style.cornerRadius
          color: Style.controlFill(false, mouseDoh.containsMouse, root.foreground, root.accent)
          borderSpec: Border.controlSpec(mouseDoh.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
          clip: true

          MouseArea {
            id: mouseDoh
            anchors.fill: parent
            hoverEnabled: true
            onClicked: root.toggleDohGuard()
          }

          Text {
            textFormat: Text.PlainText
            id: iconDoh
            anchors.left: parent.left
            anchors.leftMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            width: Style.space(22)
            horizontalAlignment: Text.AlignHCenter
            text: "󰒃"
            font.family: root.fontFamily
            font.pixelSize: Style.font.icon
            color: root.dohPrevention ? root.accent : root.textSecondary
          }

          ToggleSwitch {
            id: toggleDoh
            anchors.right: parent.right
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            checked: root.dohPrevention
            accent: root.accent
            onToggled: root.toggleDohGuard()
          }

          Column {
            anchors.left: iconDoh.right
            anchors.leftMargin: Style.space(10)
            anchors.right: toggleDoh.left
            anchors.rightMargin: Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(1)

            Text {
              textFormat: Text.PlainText
              text: "Browser DoH Bypass Guard"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
              elide: Text.ElideRight
              width: parent.width
            }

            Text {
              textFormat: Text.PlainText
              text: root.dohPrevention ? "Mozilla canary domain signals browsers to obey system hosts" : "Browsers may bypass sinkhole via encrypted DoH"
              color: root.textSecondary
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              elide: Text.ElideRight
              width: parent.width
            }
          }
        }

        // AI Shield Card
        BorderSurface {
          width: parent.width
          implicitHeight: Style.space(52)
          radius: Style.cornerRadius
          color: Style.controlFill(false, mouseAi.containsMouse, root.foreground, root.accent)
          borderSpec: Border.controlSpec(mouseAi.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
          clip: true

          MouseArea {
            id: mouseAi
            anchors.fill: parent
            hoverEnabled: true
            onClicked: root.toggleAi()
          }

          Text {
            textFormat: Text.PlainText
            id: iconAi
            anchors.left: parent.left
            anchors.leftMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            width: Style.space(22)
            horizontalAlignment: Text.AlignHCenter
            text: "󰚩"
            font.family: root.fontFamily
            font.pixelSize: Style.font.icon
            color: root.aiProtection ? root.accent : root.textSecondary
          }

          ToggleSwitch {
            id: toggleAi
            anchors.right: parent.right
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            checked: root.aiProtection
            accent: root.accent
            onToggled: root.toggleAi()
          }

          Column {
            anchors.left: iconAi.right
            anchors.leftMargin: Style.space(10)
            anchors.right: toggleAi.left
            anchors.rightMargin: Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(1)

            Text {
              textFormat: Text.PlainText
              text: "Local AI Heuristic Shield"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
              elide: Text.ElideRight
              width: parent.width
            }

            Text {
              textFormat: Text.PlainText
              text: root.aiProtection ? "Shannon entropy & typo-squatting local inference" : "AI heuristic threat classification is disabled"
              color: root.textSecondary
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              elide: Text.ElideRight
              width: parent.width
            }
          }
        }

        // Kernel Netfilter Card
        BorderSurface {
          width: parent.width
          implicitHeight: Style.space(52)
          radius: Style.cornerRadius
          color: Style.controlFill(false, mouseKernel.containsMouse, root.foreground, root.accent)
          borderSpec: Border.controlSpec(mouseKernel.containsMouse ? "hover-cursor" : "normal", root.foreground, root.accent)
          clip: true

          MouseArea {
            id: mouseKernel
            anchors.fill: parent
            hoverEnabled: true
            onClicked: root.toggleKernel()
          }

          Text {
            textFormat: Text.PlainText
            id: iconKernel
            anchors.left: parent.left
            anchors.leftMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            width: Style.space(22)
            horizontalAlignment: Text.AlignHCenter
            text: "󰟀"
            font.family: root.fontFamily
            font.pixelSize: Style.font.icon
            color: (root.kernelEnforcement && root.kernelActive) ? root.accent : (root.kernelEnforcement ? root.warning : root.textTertiary)
          }

          ToggleSwitch {
            id: toggleKernel
            anchors.right: parent.right
            anchors.rightMargin: Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            checked: root.kernelEnforcement
            accent: root.accent
            onToggled: root.toggleKernel()
          }

          Column {
            anchors.left: iconKernel.right
            anchors.leftMargin: Style.space(10)
            anchors.right: toggleKernel.left
            anchors.rightMargin: Style.space(10)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(1)

            Text {
              textFormat: Text.PlainText
              text: "Kernel Netfilter Enforcement"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              font.bold: true
              elide: Text.ElideRight
              width: parent.width
            }

            Text {
              textFormat: Text.PlainText
              text: root.kernelEnforcement ? (root.kernelActive ? ("Active nftables chain (" + root.kernelRuleCount + " rules loaded)") : "Kernel nftables enabled (waiting for hosts sync)") : "Kernel-level L3/L4 packet dropping disabled"
              color: root.textSecondary
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
              elide: Text.ElideRight
              width: parent.width
            }
          }
        }

        PanelSeparator {}

        // ---------- Custom Whitelist & Rules Section ----------
        PanelSectionHeader {
          text: "CUSTOM RULES & WHITELIST (" + (root.whitelist.length + root.blacklist.length) + ")"
          fontFamily: root.fontFamily
        }

        Item {
          width: parent.width
          implicitHeight: Style.space(32)

          Row {
            id: ruleButtons
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(8)

            Button {
              id: btnAllow
              implicitWidth: Style.space(64)
              implicitHeight: Style.space(32)
              horizontalPadding: Style.space(8)
              bordered: true
              text: "Allow"
              fontSize: Style.font.caption
              onClicked: {
                if (domainInput.text.trim() && root.addWhitelist(domainInput.text.trim())) {
                  domainInput.text = ""
                }
              }
            }

            Button {
              id: btnBlock
              implicitWidth: Style.space(64)
              implicitHeight: Style.space(32)
              horizontalPadding: Style.space(8)
              bordered: true
              text: "Block"
              fontSize: Style.font.caption
              onClicked: {
                if (domainInput.text.trim() && root.addBlacklist(domainInput.text.trim())) {
                  domainInput.text = ""
                }
              }
            }
          }

          BorderSurface {
            anchors.left: parent.left
            anchors.right: ruleButtons.left
            anchors.rightMargin: Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            implicitHeight: Style.space(32)
            radius: Style.cornerRadius
            color: Style.controlFill(false, domainInput.activeFocus, root.foreground, root.accent)
            borderSpec: Border.controlSpec(domainInput.activeFocus ? "hover-cursor" : "normal", root.foreground, root.accent)
            clip: true

            BoundedTextInput {
              id: domainInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              verticalAlignment: TextEdit.AlignVCenter
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              color: root.textPrimary
              placeholderText: "Domain (e.g. ad.example.com)"
              placeholderTextColor: root.textTertiary
              maxLength: 256
              Keys.onEscapePressed: (event) => {
                event.accepted = true
                keyCatcher.forceActiveFocus()
              }
              onPasteNoticeChanged: {
                if (pasteNotice) root.showToast(pasteNotice)
              }
              onAccepted: {
                if (domainInput.text.trim() && root.addWhitelist(domainInput.text.trim())) {
                  domainInput.text = ""
                }
              }
            }
          }
        }

        Text {
          textFormat: Text.PlainText
          visible: root.whitelist.length === 0 && root.blacklist.length === 0
          width: parent.width
          text: "No custom allow or block overrides yet."
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption - 1
          color: root.textTertiary
          horizontalAlignment: Text.AlignHCenter
          elide: Text.ElideRight
        }

        // Whitelist / Blacklist chips
        Column {
          width: parent.width
          spacing: Style.space(4)
          visible: root.whitelist.length > 0 || root.blacklist.length > 0

          Repeater {
            model: root.whitelist
            delegate: BorderSurface {
              width: parent.width
              implicitHeight: Style.space(28)
              radius: Style.cornerRadius
              color: Style.controlFill(false, false, root.foreground, root.accent)
              borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
              clip: true

              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(8)
                anchors.rightMargin: Style.space(8)
                spacing: Style.space(8)

                Text {
                  textFormat: Text.PlainText
                  text: " Allow:"
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption - 1
                  color: root.accent
                  font.bold: true
                }

                Text {
                  textFormat: Text.PlainText
                  Layout.fillWidth: true
                  text: modelData
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  color: root.foreground
                  elide: Text.ElideRight
                }

                MouseArea {
                  id: wlRemoveArea
                  Layout.preferredWidth: Style.space(22)
                  Layout.preferredHeight: Style.space(22)
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: root.removeWhitelist(modelData)

                  Text {
                    textFormat: Text.PlainText
                    anchors.centerIn: parent
                    text: ""
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    color: wlRemoveArea.containsMouse ? root.foreground : root.textSecondary
                  }
                }
              }
            }
          }

          Repeater {
            model: root.blacklist
            delegate: BorderSurface {
              width: parent.width
              implicitHeight: Style.space(28)
              radius: Style.cornerRadius
              color: Style.controlFill(false, false, root.foreground, root.accent)
              borderSpec: Border.controlSpec("normal", root.foreground, root.accent)
              clip: true

              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(8)
                anchors.rightMargin: Style.space(8)
                spacing: Style.space(8)

                Text {
                  textFormat: Text.PlainText
                  text: " Block:"
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption - 1
                  color: root.urgent
                  font.bold: true
                }

                Text {
                  textFormat: Text.PlainText
                  Layout.fillWidth: true
                  text: modelData
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  color: root.foreground
                  elide: Text.ElideRight
                }

                MouseArea {
                  id: blRemoveArea
                  Layout.preferredWidth: Style.space(22)
                  Layout.preferredHeight: Style.space(22)
                  hoverEnabled: true
                  cursorShape: Qt.PointingHandCursor
                  onClicked: root.removeBlacklist(modelData)

                  Text {
                    textFormat: Text.PlainText
                    anchors.centerIn: parent
                    text: ""
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    color: blRemoveArea.containsMouse ? root.foreground : root.textSecondary
                  }
                }
              }
            }
          }
        }

        // ---------- Bottom Meta Footer ----------
        Text {
          textFormat: Text.PlainText
          width: parent.width
          horizontalAlignment: Text.AlignHCenter
          elide: Text.ElideRight
          text: "OmaBlock v" + root.pluginVersion + " • Updated: " + root.lastUpdated
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption - 2
          color: root.textSecondary
        }

        Item {
          width: parent.width
          height: Style.space(20)
          implicitHeight: Style.space(20)
        }
      }
    }

    // About & Imprint Modal Overlay
    Rectangle {
      id: aboutOverlay
      anchors.fill: parent
      visible: root.showAboutModal
      color: root.overlayBackground
      clip: true
      z: 99

      MouseArea {
        anchors.fill: parent
        // Block underlying clicks
      }

      ScrollView {
        id: aboutScroll
        anchors.fill: parent
        anchors.margins: Style.space(20)
        clip: true
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

        Column {
          width: aboutScroll.availableWidth
          spacing: Style.space(12)

          RowLayout {
            width: parent.width
            spacing: Style.space(8)

            Text {
              id: aboutTitleText
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: root.pluginName
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
              elide: Text.ElideRight
            }

            Rectangle {
              visible: root.pluginVerified
              implicitWidth: verifBadgeText.implicitWidth + Style.space(8)
              implicitHeight: Style.space(18)
              radius: Style.space(4)
              color: root.selectedFill
              border.color: root.accent
              border.width: 1
              Layout.alignment: Qt.AlignVCenter

              Text {
                id: verifBadgeText
                textFormat: Text.PlainText
                anchors.centerIn: parent
                text: "VERIFIED"
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 2
                font.bold: true
                color: root.accent
              }
            }

            Button {
              id: closeAboutBtn
              text: "\uf00d"
              tooltipText: "Close"
              bordered: true
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              onClicked: root.showAboutModal = false
            }
          }

          Text {
            textFormat: Text.PlainText
            width: parent.width
            wrapMode: Text.WordWrap
            text: "Version: " + root.pluginVersion + "\nAuthor: " + root.pluginAuthor + "\nLicense: " + root.pluginLicense + "\n\n" + root.pluginDescription
            color: root.textSecondary
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            lineHeight: 1.3
          }

          PanelSeparator {
            width: parent.width
            foreground: root.foreground
          }

          Button {
            width: parent.width
            text: "GitHub / Contact"
            iconText: "󰊤"
            bordered: true
            foreground: root.foreground
            accent: root.accent
            fontFamily: root.fontFamily
            fontSize: Style.font.caption
            onClicked: root.safeOpenUrl("https://github.com/ozdil")
          }

          Button {
            width: parent.width
            text: "Buy Me a Coffee"
            iconText: "󰅖"
            bordered: true
            foreground: root.foreground
            accent: root.accent
            fontFamily: root.fontFamily
            fontSize: Style.font.caption
            onClicked: root.safeOpenUrl("https://buymeacoffee.com/ozdil")
          }
        }
      }
    }
    }
  }
}
